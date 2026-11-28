#pragma once
// Meilisearch's JSON on the way in and out: settings checked, merged and rendered in its order, the parameters of a
// search read from a body or a query string into the library's request, errors worded as it words them.
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "search_run.h"
#include "../../shared/json/json_doc.h"

namespace socketley::search
{

using json::jvalue;

// socketley's setting of the filter an idp token's search of the index is held to, absent until set.
inline constexpr std::string_view tenant_filter_setting = "x-socketley-tenantFilter";
// The longest primary key a write may name, as Meilisearch takes; the journal's own bound is above it.
inline constexpr size_t max_primary_key = 511;

// The settings of a new index, in Meilisearch's order.
jvalue default_settings();
// `patch` (a whole settings object, or one key's value with `key` set) checked and merged into `settings`, a null
// value setting that key back to its default; false with `err` at the first fault.
bool merge_settings(jvalue& settings, const jvalue& patch, std::string_view key, api_error& err);
// The library's settings from a full settings object; `dictionaries` the directory x-socketley-segmentation names a
// file of.
index_settings typed_settings(const jvalue& settings, std::string_view dictionaries = {});
// The setting names, in Meilisearch's order, and the path segment of each (`ranking-rules`).
const std::vector<std::pair<std::string, std::string>>& setting_names();
// What a PUT, PATCH or DELETE of a settings path takes: PATCH for the objects, PUT for the rest.
bool setting_takes_patch(std::string_view key);

// A search body or query string read into `out`; false with `err`.
bool read_search(const jvalue& body, search_request& out, api_error& err, std::string_view where = {});
// A query string as a JSON object of strings, its lists split at commas where `lists` names them.
jvalue query_object(std::string_view query);
// A GET search's query string turned into the body a POST would carry.
bool search_from_query(std::string_view query, jvalue& out, api_error& err);
// A filter as Meilisearch takes it (a string, an array of strings and arrays) parsed into ANDed trees.
bool read_filter(const jvalue& f, std::vector<filter_node>& out, api_error& err, const std::string& code);
// The documents of a Meilisearch payload in its three formats (kind json, ndjson, csv with `delim`); false with `err`.
bool read_documents(std::string_view kind, char delim, std::string_view body, std::vector<jvalue>& out, api_error& err);

// JSON helpers.
std::string jstr(std::string_view s);
std::string found(const jvalue& v);   // "a string: `\"x\"`" and the like
std::string rfc3339(int64_t ns);
std::string iso_duration(int64_t ns);
int64_t now_ns();
// A steady clock's nanoseconds, for how long something took: a step of the wall clock never makes it negative.
int64_t mono_ns();
std::string uuid_v4();
std::string uuid_v7();
// Whether an index uid is one Meilisearch takes: 1 to 400 of [A-Za-z0-9_-].
bool index_uid_valid(std::string_view uid);
// Whether `uid` can name an index's directory under <dir>/indexes/ -- one path component of printable bytes, never
// `.` or `..` -- the rule the files rely on, under each API's narrower one, checked where a name meets them.
bool index_dir_name_ok(std::string_view uid);
// A swap of index directories under `base` that a crash cannot leave half done or run twice.  <dir>/swap.todo names
// the task, how many of its pairs are done and each pair (a, b, whether b is only a's new name); a pair's marker
// file goes with a's directory, so found under b it says the pair was exchanged.
struct swap_pair
{
    std::string a, b;
    bool rename{false};
};
// Every pair from `done` on exchanged, each counted in swap.todo once it is; `resume` where a crash may have left
// the first of them part way.
void swap_directories(const std::string& dir, uint64_t task, const std::vector<swap_pair>& pairs, size_t done,
                      bool resume, bool sync);
// swap.todo as a start finds it: false where there is none, or it does not read.
bool read_swap_todo(const std::string& dir, uint64_t& task, size_t& done, std::vector<swap_pair>& pairs);
// Whether a key's index pattern (`*`, `shop-*`, `shop`) covers `uid`.
bool index_pattern_covers(const std::string& p, const std::string& uid);
// A directory and everything in it removed.
void remove_tree(const std::string& path);
// A query string's value with %xx and + undone.
std::string url_decode(std::string_view s);

// Settings as answers and dumps show them: an embedder's apiKey redacted, the rest as kept.
std::string shown_settings(const std::string& kept);
// A secret as Meilisearch shows it (a task's, a chat workspace's apiKey): its first characters by its length, then X's.
std::string hidden_secret(const std::string& s);

}   // namespace socketley::search
