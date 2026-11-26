#pragma once
// The Redis Query Engine's FT.* over the cache's hashes (plan 6.25): an index FT.CREATE names over the hashes under
// its prefixes, its TEXT fields searched by words (BM25, as Redis 8 scores by default), NUMERIC and TAG ones filtered,
// VECTOR ones searched by KNN, each an index of the search library in memory.  A write's keys are noted as the cache
// takes the command, and an index is brought up to them before it answers; a write whose keys cannot be named (EVAL,
// FLUSHALL) has the index read again whole.  The definitions are kept beside the cache's dump and the indexes made
// again from the hashes at the first use after a start.  A field named `$.f.a.b` is a path into the JSON document a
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
    // A write command and its arguments as the cache takes it, before it runs.
    void noted(uint32_t cmd_hash, const std::string_view* args, int argc);
    // An FT.* command answered in RESP into `rb`.
    void command(const std::string_view* args, int argc, std::string& rb);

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
        // FT.CREATE's arguments as written, kept for the next start.
        std::vector<std::string> definition;
    };

    bool create(const std::vector<std::string>& a, std::string& why);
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
};
