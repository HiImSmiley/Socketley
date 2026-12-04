#pragma once
// jsonpath as Postgres reads, writes and runs it (jsonpath_scan.l, jsonpath_gram.y, jsonpath.c, jsonpath_exec.c): a
// jsonpath datum is the text jsonpath_out writes, read back for each run.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include "db_types.h"

namespace socketley::sql::db
{
struct db_error;
}

namespace socketley::sql::db::jsonpath
{

// jsonpath_in: the text jsonpath_out writes for `text`, false with Postgres' refusal in `e`.
bool parse(std::string_view text, std::string& canonical, db_error& e);

enum class outcome : uint8_t { ok, not_found, error };

struct run_options
{
    bool throw_errors{true};   // false for silent => true and the @? and @@ operators
    bool use_tz{false};        // the _tz functions: casts between datetimes with and without a zone allowed
    const zone* tz{nullptr};   // TimeZone, for those casts and .datetime()'s defaults
    int64_t now_us{0};         // the transaction's timestamp, for a time's date
    std::function<void(const db_error&)> notice;   // a WARNING while it runs (a precision reduced)
    uint64_t deadline_us{0};                       // statement_timeout and its clock, for like_regex's matching
    const std::function<uint64_t()>* clock{nullptr};
};

// executeJsonPath: `path` (a jsonpath datum's text) over the jsonb text `doc`, with the jsonb text `vars` (null for
// none); each item found is appended to `found` as jsonb text when it is given.  An error that is thrown sets `e`;
// with errors suppressed the outcome is error and `e` stays empty.
outcome run(std::string_view path, std::string_view doc, const std::string_view* vars, const run_options& o,
            std::vector<std::string>* found, db_error& e);

}   // namespace socketley::sql::db::jsonpath
