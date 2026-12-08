#pragma once
// What the files of the built-in functions share (db_funcs*.cpp): the registry they add to, the shape of a row
// function, and the small helpers over their arguments.
#include <deque>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "db_datetime.h"
#include "db_regex.h"
#include "../../shared/json/json_doc.h"
#include "db_txn.h"
#include "db_types.h"

namespace socketley::sql::db::fn
{

inline db_error err(std::string state, std::string msg) { return db_error{std::move(state), std::move(msg)}; }

// RE_compile_and_cache: the pattern compiled, from the last 32 kept as Postgres keeps them; 2201B for one refused.
bool re_compile(std::string_view pattern, const are::flags& f, std::shared_ptr<const are::program>& out, db_error& e);
// RE_execute from byte `from`: `found` and the groups' byte offsets (`most` as are::exec); false with 57014 past the
// statement's deadline or 2201B for a match too complex to finish.
bool re_exec(const are::program& p, std::string_view s, size_t from, std::vector<int>& groups, int most,
             const are::limits& lim, bool& found, db_error& e);
inline are::limits re_limits(const eval_context& cx) { return {cx.deadline_us, cx.now_us}; }

using A = std::span<const datum>;
using N = std::span<const bool>;
#define ROW_FN(name) bool name(eval_context& cx, A a, N n, datum& o, bool& on, db_error& e)
#define UNUSED_ROW (void)cx, (void)a, (void)n, (void)on, (void)e

struct registry
{
    std::deque<func_info> funcs;
    std::deque<agg_info> aggs;
    std::vector<operator_info> ops;
    std::vector<cast_info> casts;
    std::map<std::string, std::vector<const func_info*>, std::less<>> by_name;
    std::map<uint32_t, const func_info*> by_oid;
    uint32_t next_oid = 8000;
};

const func_info* add_fn(registry& r, std::string_view name, std::vector<type_oid> args, type_oid result, row_fn f,
                        bool strict = true, volatility vol = volatility::immutable, bool variadic = false);
// An aggregate: `strict` false where its step sees NULL arguments (count(*), string_agg's delimiter, json_agg).
void add_agg(registry& r, std::string_view name, std::vector<type_oid> args, type_oid result, type_ref state,
             row_fn step, row_fn final, bool init_null, bool strict = true);
void add_window(registry& r, std::string_view name, std::vector<type_oid> args, type_oid result);
void add_srf(registry& r, std::string_view name, std::vector<type_oid> args, type_oid result);
void add_op(registry& r, std::string_view op, type_oid l, type_oid rt, type_oid result, row_fn f,
            std::string_view commutator = {}, std::string_view negator = {});
void add_cast(registry& r, type_oid from, type_oid to, cast_context ctx, row_fn f);

// The topics' tables.
void register_json(registry& r);
void register_arrays(registry& r);
void register_text(registry& r);
// The text of a json object's member (the last of a duplicate) or an array's element as written; none where absent.
std::optional<std::string_view> json_step(std::string_view s, const std::string* key, int64_t index);
// What json_populate builds by: the source's kind, TimeZone, the domains' rules, the arena of the values.
struct populate_context
{
    bool jsonb_src{false};
    const zone* tz{nullptr};
    const domain_checker* domains{nullptr};
    arena& a;
};
// populate_record_field of Postgres' jsonfuncs.c: one JSON value as a value of `t` -- a scalar's text through its
// input, an array from a JSON array (or a string in its text form), a composite from an object (or its text form) --
// then held to `domain`; `raw` is the value's own text where the source is json, `key` the top-level key a hint names,
// `base` the record a composite's missing fields keep.
bool json_populate(const json::jvalue& x, std::optional<std::string_view> raw, type_ref t, type_oid domain,
                   const std::string& key, const populate_context& pc, datum& d, bool& null, db_error& e,
                   const datum* base = nullptr);
// populate_record: an object's members by the fields' names; with a `base` record a missing one keeps its value,
// without one it is NULL, held to its domain.
bool json_populate_fields(const json::jvalue& obj, std::optional<std::string_view> raw,
                          const std::vector<std::string>& names, const std::vector<type_ref>& types,
                          std::span<const type_oid> domains, const record_value* base, const populate_context& pc,
                          record_value& out, db_error& e);
// The text functions' cores, shared with jsonpath's string methods.
std::string text_lower(std::string_view s);
std::string text_upper(std::string_view s);
std::string text_initcap(std::string_view s);
std::string text_replace(std::string_view s, std::string_view from, std::string_view to);
std::string_view text_trim(std::string_view s, std::string_view set, int side);   // 0 both, 1 leading, 2 trailing
std::string_view text_split_part(std::string_view s, std::string_view d, int32_t k);   // k not 0
// Bytes that are UTF-8 without a NUL, else 22021 naming the bad sequence as Postgres does.
bool utf8_valid(std::string_view in, db_error& e);
// jsonpath's like_regex (jspConvertRegexFlags): ARE syntax with its flags -- i, s for a dot that takes a newline,
// m for ^ and $ at lines, q for a literal pattern.
bool compile_like_regex(std::string_view pattern, bool fold, bool dot_nl, bool line_anchors, bool quote,
                        std::shared_ptr<const are::program>& re, db_error& e);
// regexp_matches: each match's groups as a text[] (the whole match where there are none), all of them with 'g'.
bool regexp_matches_rows(eval_context& cx, std::string_view s, std::string_view pattern, std::string_view flags,
                         std::vector<datum>& out, db_error& e);
void register_time(registry& r);
void register_catalog(registry& r);
void register_numfmt(registry& r);
void register_math(registry& r);
void register_types(registry& r);
void register_mysql(registry& r);
void register_ranges(registry& r);
void register_geo(registry& r);

inline std::string_view sv(const datum& d) { return d.s.view(); }

inline datum bytes_out(eval_context& cx, std::string s)
{
    datum d{};
    d.s = cx.out->own(std::move(s));
    return d;
}

// What an appending aggregate step adds to: the aggregate's own bytes when `state` is them, so a step costs its new
// bytes and not the state's (string_agg over 1M rows copied terabytes), else `scratch` holding `state` or `start`.
inline std::string& agg_target(eval_context& cx, const datum& state, bool null, std::string_view start, std::string& scratch)
{
    if (!null && cx.agg_state && state.s.p == cx.agg_state->data() && state.s.n == cx.agg_state->size())
        return *cx.agg_state;
    scratch.assign(null ? start : sv(state));
    return scratch;
}

inline datum agg_out(eval_context& cx, std::string& target, std::string& scratch)
{
    if (&target == &scratch)
        return bytes_out(cx, std::move(scratch));
    datum d{};
    d.s = bytes_view{target.data(), static_cast<uint32_t>(target.size())};
    return d;
}

// The characters of UTF-8 text.
inline size_t chars(std::string_view s)
{
    size_t n = 0;
    for (const char c : s)
        if ((static_cast<unsigned char>(c) & 0xc0) != 0x80)
            ++n;
    return n;
}

// The byte offset of character `n` (0-based), or the end.
inline size_t offset_of(std::string_view s, int64_t n)
{
    if (n <= 0)
        return 0;
    int64_t c = 0;
    for (size_t i = 0; i < s.size(); ++i)
        if ((static_cast<unsigned char>(s[i]) & 0xc0) != 0x80 && c++ == n)
            return i;
    return s.size();
}

// The length of the UTF-8 character starting with `c`.
inline size_t char_len(unsigned char c) { return c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : 4; }

inline const zone& session_zone(eval_context& cx)
{
    static const zone utc = [] {
        zone z;
        dt::load_zone("UTC", z);
        return z;
    }();
    return cx.tz ? *cx.tz : utc;
}

}   // namespace socketley::sql::db::fn
