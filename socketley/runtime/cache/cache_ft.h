#pragma once
// The Redis Query Engine's FT.* over the cache's hashes (plan 6.25): an index FT.CREATE names over the hashes under
// its prefixes, its TEXT fields searched by words (BM25, as Redis 8 scores by default), NUMERIC and TAG ones filtered,
// VECTOR ones searched by KNN, each an index of the search library in memory.  A key any write names -- a RESP
// command's, the line protocol's, a script's, another runtime's -- is noted as the cache takes it, a key the memory
// limit evicted is taken from the store's list of them, and a hash with a TTL is looked at again once its time is up;
// an index is brought up to all three before it answers, and read again whole only after a flush or a load.  The
// definitions are kept beside the cache's dump and the indexes made again from the hashes at the first use after a
// start.  A field named `$.f.a.b` is a path into the JSON document a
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
    // An FT.* command answered in RESP into `rb`; the keys FT.DROPINDEX DD takes with it go to `doomed`, for the cache
    // to delete as a DEL does.
    void command(const std::string_view* args, int argc, std::string& rb, std::vector<std::string>& doomed);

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
    struct ft_index
    {
        std::string name;
        std::vector<std::string> prefixes;
        std::vector<field> fields;
        std::map<std::string, std::vector<std::string>> synonyms;
        std::unique_ptr<socketley::search::index> ix;
        std::set<std::string> dirty;
        bool full{true};
        // The indexed hashes that have a TTL, by the moment each is over (steady milliseconds) and by key.
        std::set<std::pair<int64_t, std::string>> mortal;
        std::map<std::string, int64_t> mortal_of;
        // FT.CREATE's arguments as written, kept for the next start.
        std::vector<std::string> definition;
    };

    // FT.CREATE's arguments after the verb made an index, or null with `why`.
    std::unique_ptr<ft_index> parse(const std::vector<std::string>& a, std::string& why) const;
    // Whatever the store evicted or a TTL ended since the last answer, noted as a write of that key is.
    void catch_up(ft_index& f);
    void mortal_set(ft_index& f, const std::string& key, int64_t deadline);
    bool matches(const ft_index& f, std::string_view key) const;
    bool refresh(ft_index& f, std::string& why);
    void apply(ft_index& f, std::vector<std::string> keys, std::string& why);
    void save() const;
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
    // The store's evictions: the names it logged while an index exists, and its count when they were last read.
    std::vector<std::string> m_evicted;
    uint64_t m_evicted_seen{0};
};
