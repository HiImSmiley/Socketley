#pragma once
// The Redis Query Engine's FT.* over the cache's hashes and JSON documents: an index FT.CREATE defines over the keys
// under its prefixes, read as Redis 8.12 reads them (its tokenizer, stems, stop words, tags, numbers, geo points and
// shapes, vectors), searched with its query language, scored by its scorers and aggregated by its pipeline
// (socketley/shared/search/rq_*).  A key any write names -- a RESP command's, the line protocol's, a script's -- is
// noted with the next document id as the write takes it, and the indexes take the noted keys up, in that order, before
// they answer, so ids and ties follow the writes as Redis's do.  A key the memory limit evicted is taken from the
// store's list of them, and a hit whose key is gone is dropped from its index when found.  A new index reads the
// keyspace in ticks of a budget, so a large one does not hold the loop; until it is through FT.INFO says `indexing 1`.
// Under --shards every shard holds its own part of each index: definitions go to every shard, and a search's parts
// (each shard's hits with their records, statistics and content) are put together where the client is, scored with
// the statistics of the whole and ordered as one index would order them.  The definitions are kept beside the cache's
// dump and the indexes made again from the keys at the first use after a start.
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

class cache_store;

namespace socketley::search::rq
{
class index;
struct schema;
struct expr;
struct expr_deleter;
}

class cache_ft
{
public:
    // `shared_path`, where set, is read when `defs_path` does not exist yet.
    cache_ft(cache_store& store, std::string defs_path, std::string shared_path = {});
    ~cache_ft();

    // Whether writes concern it: an index to keep, or dictionaries a flush drops.
    bool any() const { return !m_indexes.empty() || !m_dicts.empty(); }
    // A key some write names, before or after it ran; and a write that names none and may change any (FLUSHALL).
    void touched(std::string_view key);
    void touched_all();
    // A key whose time to live a write set: its document stays until the key is gone.
    void ttl_touched(std::string_view key);
    // Whether an FT.* verb changes definitions or keys, which a read-only cache refuses.
    static bool writes(std::string_view verb);
    // And of those, the ones that make the indexes hold more, which a cache at its memory limit refuses.
    static bool grows(std::string_view verb);
    // Whether a verb is one the shards all answer, their parts put together by ext_gather_ft.
    static bool gathers(std::string_view verb);
    // An FT.* command answered into `rb` in the client's protocol (`r3`); a command carrying the gather mark as its
    // last argument answers its shard's part instead.  The keys FT.DROPINDEX DD, FT.DROP and FT.DEL take go to
    // `doomed`, and the hashes FT.ADD writes to `writes`, for the cache to apply as the client's own commands.
    void command(const std::string_view* args, int argc, std::string& rb, std::vector<std::string>& doomed,
                 bool r3 = false, std::vector<std::vector<std::string>>* hsets = nullptr);
    // Every definition, synonym group and dictionary as the FT.* command that makes it, for a follower's first copy;
    // and all of them dropped, as a follower does before it takes that copy.
    void commands(std::vector<std::vector<std::string>>& out);
    void reset();
    // Whether an index is being read in behind the answers, which the cache then ticks.
    bool busy() const;
    // One tick's share of it, at most `budget_us` of this thread; whether anything is left.
    bool work(int64_t budget_us);
    // INFO's search section lines ("search_number_of_indexes:1"...), this shard's part.
    void info(std::string& out);

    struct ft_index;

private:
    // The noted keys taken up by every index, in the order they were noted.
    void catch_up();
    void catch_up(ft_index& f);
    // `key` read again into `f` under `id`, or taken out where it is no longer one of its documents.
    void reindex(ft_index& f, const std::string& key, uint64_t id);
    bool matches(const ft_index& f, std::string_view key) const;
    // Some of `f`'s collector cycle until `until_us`, one begun where it is due.
    void collect(ft_index& f, int64_t until_us);
    // Some of `f`'s walk of the keyspace, until `until_us`; whether it is through.
    bool scan(ft_index& f, int64_t until_us);
    // The definitions written whole, or one record put at the file's end.
    void save();
    void append(const std::vector<std::string_view>& parts);
    // The indexes' bytes told to the store, which counts them against --maxmemory.
    void account();
    void load();
    ft_index* find(std::string_view name_or_alias);
    void drop(std::string name);

    void create(const std::string_view* args, int argc, std::string& rb, bool ifnx);
    void alter(const std::string_view* args, int argc, std::string& rb, bool ifnx);
    void dropindex(const std::string_view* args, int argc, std::string& rb, std::vector<std::string>& doomed,
                   bool legacy, bool ifx);
    // A gathered FT.SEARCH under --shards answers in two rounds: each shard's statistics for the query, then its best
    // hits scored with the statistics of them all (`global`), so no shard sends a hit that cannot be on the page.
    enum class gather_round : uint8_t { whole, stats, global };
    void query(const std::string_view* args, int argc, std::string& rb, bool r3, bool gathered,
               gather_round round = gather_round::whole, std::string_view global = {});
    void legacy(const std::string_view* args, int argc, std::string& rb, std::vector<std::string>& doomed,
                std::vector<std::vector<std::string>>* hsets);

    cache_store& m_store;
    std::string m_defs_path, m_shared_path;
    std::map<std::string, std::unique_ptr<ft_index>> m_indexes;
    std::map<std::string, std::string> m_aliases;
    std::map<std::string, std::set<std::string>> m_dicts;
    std::set<std::string> m_ttl_noted;
    bool m_loaded{false};
    // The definitions file's bytes when last written whole, and those put at its end since (0 and 0: write it whole).
    size_t m_defs_whole{0}, m_defs_added{0};
    // The keys written since the indexes last took them up, by the id each took then, and the id by key.
    std::map<uint64_t, std::string> m_noted;
    std::unordered_map<std::string, uint64_t> m_noted_id;
    // The store's evictions: the names it logged while an index exists, and its count when they were last read.
    std::vector<std::string> m_evicted;
    uint64_t m_evicted_seen{0};
    // A bit for each dialect a query was parsed in since the last flush (INFO's search_dialect_statistics).
    uint8_t m_dialects_used{0};
};

// The parts the shards answered for a gathered FT.* command, as the one reply (cache_ext.cpp's ext_gather_merge).
bool ext_gather_ft(const std::string_view* parts, size_t n, std::string& out);
// A gathered FT.SEARCH's second round from its first: the command again with the statistics of every shard summed,
// as RESP; false when the parts are not such a first round's.
bool ext_gather_ft_global(const std::string_view* parts, size_t n, std::string& raw);
// FT.CONFIG's parameters as CONFIG GET and CONFIG SET name them (search-*): false when `name` is none of them.
bool cache_ft_config_get(std::string_view name, std::string& out);
// False with `why` when the value is refused; true when it would be taken (and is, with `apply`) or names none of
// them (`known` then false).
bool cache_ft_config_set(std::string_view name, std::string_view value, std::string& why, bool& known, bool apply);
