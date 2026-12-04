#pragma once
// Postgres' regular expressions (src/backend/regex, Henry Spencer's ARE engine) as the sql runtime's functions see
// them: the same syntax, errors, back references, lookaround and the same rules for which text a group captures.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::sql::db::are
{

// regcomp's cflags as the SQL functions set them (regexp.c parse_re_flags).
struct flags
{
    bool advanced{true};   // ARE (default) or, with extended alone, an ERE; neither: a BRE
    bool extended{true};
    bool icase{false};
    bool nlstop{false};    // . and [^ stop at a newline
    bool nlanch{false};    // ^ and $ match at a newline
    bool expanded{false};  // x: blanks and #-comments ignored
    bool quote{false};     // q: the whole pattern a literal
    bool nosub{false};     // REG_NOSUB: no group is asked for, so only back references' groups are tracked
};

// A statement's deadline, polled while a match runs.
struct limits
{
    uint64_t deadline_us{0};
    const std::function<uint64_t()>* now{nullptr};
};

enum class status : uint8_t { match, no_match, timed_out, too_complex };

struct program;

// pg_regcomp: false with the error's text (regerrs.h, without "invalid regular expression: ") in `why`.
bool compile(std::string_view pattern, const flags& f, std::shared_ptr<const program>& out, std::string& why);

// pg_regexec from byte `from` of `s`, its anchors and constraints reading the whole of `s`: begin and end byte offsets
// per group (group 0 the match), -1 for a group that took no part; `most` groups at most (0: whether there is a match,
// 1: where), -1 for all.  A program keeps what its matches learnt, so it is matched on one thread at a time.
status exec(const program& p, std::string_view s, size_t from, std::vector<int>& groups, int most, const limits& lim);

// The number of capturing groups (re_nsub).
size_t group_count(const program& p);

}   // namespace socketley::sql::db::are
