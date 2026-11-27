#pragma once
// The Redis Query Engine's FT.* over the cache's hashes (plan 6.25): an index FT.CREATE names over the hashes under
// its prefixes, its TEXT fields searched by words (BM25, as Redis 8 scores by default), NUMERIC and TAG ones filtered,
// VECTOR ones searched by KNN, each an index of the search library in memory.  A key any write names -- a RESP
// command's, the line protocol's, a script's, another runtime's -- is noted as the cache takes it, a key the memory
// limit evicted is taken from the store's list of them, and a hash with a TTL is looked at again once its time is up;
// an index is brought up to all three before it answers, and read again whole only after a flush or a load.
//
// No build holds the loop.  A command works at its index for two milliseconds, which builds a small index whole and
// applies a few writes, so both answer exactly; what is left -- a large index's first build, the one after FLUSHALL
// or FT.SYNUPDATE, a long list of writes -- goes on in the background as Redis's does: each tick the loop reads
// hashes into a batch within its budget, a thread of the index's own stages and builds the batch and merges segments,
// and the loop publishes what it made.  Until it is done FT.INFO says `indexing 1` with `percent_indexed`, and a
// search answers from what is indexed so far.  What the indexes hold is counted against the cache's --maxmemory.
//
// The definitions are kept beside the cache's dump, a dictionary's change as one record at its end, and the indexes
// made again from the hashes at the first use after a start.  A field named `$.f.a.b` is a path into the JSON document a
// hash field `f` holds: the document is read at indexing and what the path reaches is indexed under that name, as a
// hash field is (there is no JSON type in the cache; one would map its paths the same way).
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

class cache_store;

namespace socketley
{
class hash_pool;
}

namespace socketley::search
{
class index;
struct query_node;
}

class cache_ft
{
public:
    cache_ft(cache_store& store, std::string defs_path);
    ~cache_ft();

    bool any() const { return !m_indexes.empty(); }
    // A key some write names, before or after it ran; and a write that names none and may change any (FLUSHALL).
    void touched(std::string_view key);
    void touched_all();
    // Whether an FT.* verb changes definitions or keys, which a read-only cache refuses.
    static bool writes(std::string_view verb);
    // And of those, the ones that make the indexes hold more, which a cache at its memory limit refuses.
    static bool grows(std::string_view verb);
    // An FT.* command answered in RESP into `rb`; the keys FT.DROPINDEX DD takes with it go to `doomed`, for the cache
    // to delete as a DEL does.
    void command(const std::string_view* args, int argc, std::string& rb, std::vector<std::string>& doomed);
    // Every definition, synonym group and dictionary as the FT.* command that makes it, for a follower's first copy;
    // and all of them dropped, as a follower does before it takes that copy.
    void commands(std::vector<std::vector<std::string>>& out);
    void reset();
    // Whether an index is being built or merged behind the answers, which the cache then ticks.
    bool busy() const;
    // One tick's share of it, at most `budget_us` of this thread; whether anything is left.
    bool work(int64_t budget_us);

private:
    struct field
    {
        enum class kind : uint8_t { text, numeric, tag, vector };
        std::string name, alias;
        kind k{kind::text};
        double weight{1.0};
        bool sortable{false};
        char separator{','};
        bool case_sensitive{false};
        uint32_t dim{0};
        std::string metric{"COSINE"};
        // A `$.f.a.b` field: `f` the hash field holding the JSON document, `a`, `b` the members down to the value.
        std::string hash_field;
        std::vector<std::string> path;
    };
    struct batch;
    struct job;
    struct ft_index
    {
        ft_index();
        ~ft_index();
        std::string name;
        std::vector<std::string> prefixes;
        std::vector<field> fields;
        std::map<std::string, std::vector<std::string>> synonyms;
        // Shared with a batch the worker holds, which an index made again in the meantime outlives.
        std::shared_ptr<socketley::search::index> ix;
        std::set<std::string> dirty;
        bool full{true};
        // The indexed hashes that have a TTL, by the moment each is over (steady milliseconds) and by key.
        std::set<std::pair<int64_t, std::string>> mortal;
        std::map<std::string, int64_t> mortal_of;
        // A build's walk of the keyspace: that it is not over, the prefix it is in and the store's cursor there.
        bool scanning{false};
        size_t scan_prefix{0};
        uint64_t scan_cursor{0};
        // The documents read for the next batch, that its segments are too many, and the bytes they hold.
        std::unique_ptr<batch> next;
        bool merge_due{false};
        // A build's walk has ended: its segments are made one, once, when nothing else waits.
        bool whole_due{false};
        // Documents written into it since its segments were last made one: each left a dead copy in an older segment.
        size_t churned{0};
        size_t memory{0};
        // FT.CREATE's arguments as written, kept for the next start.
        std::vector<std::string> definition;
    };

    // FT.CREATE's arguments after the verb made an index, or null with `why`.
    std::unique_ptr<ft_index> parse(const std::vector<std::string>& a, std::string& why) const;
    // Whatever the store evicted or a TTL ended since the last answer, noted as a write of that key is.
    void catch_up(ft_index& f);
    void mortal_set(ft_index& f, const std::string& key, int64_t deadline);
    bool matches(const ft_index& f, std::string_view key) const;
    // A new, empty index of `f`'s definition and its walk of the keyspace begun; false with `why`.
    bool begin_build(ft_index& f, std::string& why);
    // `key`'s document read from its hash into `ops`, or its removal where there is none.
    void add_doc(ft_index& f, const std::string& key, int64_t now_ms, batch& into);
    // Documents read into the next batch until it holds `want` or `until_us` has come: noted keys first, then the
    // walk's.  Whether anything is left to read.
    bool gather(ft_index& f, int64_t until_us, size_t want);
    // The next batch staged, built and published on this thread; false with `why`.
    bool publish_now(ft_index& f, std::string& why);
    // What a command does before it answers: two milliseconds at its index, the rest left to the ticks.
    bool settle(ft_index& f, std::string& why);
    // A batch or a merge of `f` handed to the worker with whatever is to be freed (that alone where `f` is null), and
    // the one it finished published.
    void submit(ft_index* f, bool merge, bool whole = false);
    // The worker given its next job where it has none: a merge an index owes, else a batch that is ready.
    void start_job();
    // `documents` published into `f`: counted towards the rewrite that has its segments made one.
    void wrote(ft_index& f, size_t documents);
    void finish_job();
    bool indexing(const ft_index& f) const;
    // The indexes' bytes told to the store, which counts them as its own.
    void account();
    // Every hash under `f`'s prefixes, by the store's own walk.
    std::vector<std::string> keys_under(const ft_index& f) const;
    // The definitions written whole, or one record put at the file's end.
    void save();
    void append(const std::vector<std::string_view>& parts);
    void load();
    const field* field_of(const ft_index& f, std::string_view name) const;
    // What `fd` takes from `key`: the hash field's value, or the scalars its path reaches in the JSON document there
    // (each item of an array it ends at, `listed` then set), none where there is nothing.
    std::vector<std::string> values_of(std::string_view key, const field& fd, bool& listed) const;
    // A field as FT.SEARCH's RETURN and FT.AGGREGATE read it: `name`'s field, or the hash field of that name.
    std::optional<std::string> value_of(std::string_view key, const field* fd, std::string_view name) const;

    void search(ft_index& f, const std::string_view* args, int argc, std::string& rb);
    void aggregate(ft_index& f, const std::string_view* args, int argc, std::string& rb);
    void info(const ft_index& f, std::string& rb) const;

    cache_store& m_store;
    std::string m_defs_path;
    std::map<std::string, std::unique_ptr<ft_index>> m_indexes;
    std::map<std::string, std::set<std::string>> m_dicts;
    bool m_loaded{false};
    // The definitions file's bytes when it was last written whole, and those put at its end since.
    size_t m_defs_whole{0}, m_defs_added{0};
    // The batch or merge that is out, and the pool's one lane it runs on, away from the loop.
    std::shared_ptr<job> m_job;
    std::unique_ptr<socketley::hash_pool> m_lane;
    // What is to be freed away from the loop: indexes made again or dropped, jobs done.
    std::vector<std::shared_ptr<void>> m_trash;
    // The store's evictions: the names it logged while an index exists, and its count when they were last read.
    std::vector<std::string> m_evicted;
    uint64_t m_evicted_seen{0};
};
