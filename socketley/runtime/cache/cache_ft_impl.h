#pragma once
// What cache_ft.cpp (definitions, indexing, the commands that manage them) and cache_ft_query.cpp (searches,
// aggregations and their replies, the shards' parts put together) share.
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "cache_ft.h"
#include "../../shared/json/jpath.h"
#include "../../shared/search/rq_agg.h"
#include "../../shared/search/rq_score.h"

namespace rq = socketley::search::rq;

struct cache_ft::ft_index
{
    std::string name;
    // FT.CREATE's arguments after the name, FT.ALTER's fields added at their end.
    std::vector<std::string> definition;
    std::unique_ptr<rq::index> ix;
    rq::expr_ptr filter;
    // ON JSON: each field's path, compiled.
    std::vector<socketley::json::jpath> paths;
    // The walk of the keyspace a new index reads its keys by: whether it is on, the prefix it is in, the store's
    // cursor there, and the keys it read.
    bool scanning{false};
    size_t scan_prefix{0};
    uint64_t scan_cursor{0};
    uint64_t scanned{0};
    // Documents that failed, the last error and its key, as a whole and by field.
    uint64_t failures{0};
    std::string last_error, last_error_key;
    std::vector<uint64_t> field_failures;
    std::vector<std::string> field_error, field_error_key;
    // FT.INFO's counters.
    uint64_t uses{0}, admin_ops{0};
    uint64_t dialects[4]{};
    double indexing_ms{0};
    uint64_t gc_cycles{0}, gc_bytes{0};
    double gc_ms{0};
    // The last document id before the scan began: a document indexed later is newer than the scan.
    uint64_t scan_from{0};
    // The steady milliseconds of the collector's last run.
    int64_t last_gc_ms{0};
    // TEMPORARY: the steady milliseconds of its last use.
    int64_t last_use_ms{0};
};

namespace ftx
{

// FT.CONFIG's value of a parameter by its name ("TIMEOUT"), and as a number.
std::string cfg(std::string_view name);
int64_t cfg_int(std::string_view name, int64_t dflt);

// ON HASH, a field `$.f.path` the hash does not hold by that name: what the path reaches in the JSON the hash field
// `f` holds (the hash field itself for `$.f`); false when the name is no such path.
bool hash_path(const cache_store& st, const std::string& key, const std::string& name,
               std::vector<socketley::json::jnode>& out);

// FT.CREATE's arguments after the index's name read into `s`; false with `err` Redis's whole error.
bool parse_definition(const std::vector<std::string>& def, rq::schema& s, std::string& err);
// FT.ALTER's SCHEMA ADD fields appended to `s`; false with `err`.
bool parse_fields(const std::vector<std::string>& a, size_t i, rq::schema& s, std::string& err);

// A document's content as a reply or a LOAD reads it: a hash's fields in their order, or a JSON document's text as
// "$"; `gone` where its key holds nothing any more.
struct doc_content
{
    bool json{false};
    bool gone{false};
    std::vector<std::pair<std::string, std::string>> f;
};

// What a query gave: its hits with their records and statistics, and each hit's content once read.
struct result
{
    rq::partial part;
    std::vector<doc_content> docs;
    std::vector<char> have;
    // The hits the shards found where they sent only their best, 0 when every hit is here.
    uint64_t total{0};
};

// Steady clock milliseconds and microseconds.
int64_t now_ms();
int64_t now_us();
std::string lower(std::string_view s);
std::string upper(std::string_view s);
bool ieq(std::string_view a, std::string_view b);
std::string not_found(std::string_view name);

}   // namespace ftx
