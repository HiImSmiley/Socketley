#pragma once
// What the files of the built-in functions share (db_funcs*.cpp): the registry they add to, the shape of a row
// function, and the small helpers over their arguments.
#include <deque>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "db_datetime.h"
#include "db_txn.h"
#include "db_types.h"

namespace socketley::sql::db::fn
{

inline db_error err(std::string state, std::string msg) { return db_error{std::move(state), std::move(msg)}; }

// A pattern the regex engine refused, in the words of Postgres' regerror where it has them.
inline db_error regex_error(const std::string& why)
{
    static const std::pair<const char*, const char*> words[] = {
        {"missing closing )", "parentheses () not balanced"}, {"unexpected )", "parentheses () not balanced"},
        {"missing closing ]", "brackets [] not balanced"}, {"invalid repeat count", "invalid repetition count(s)"},
        {"missing argument to repetition operator", "quantifier operand invalid"},
        {"bad repetition operator", "quantifier operand invalid"}, {"invalid escape sequence", "invalid escape \\ sequence"},
        {"invalid character class range", "invalid character range"}};
    // The engine runs in time linear in the string, which a back reference cannot (plan 6.3: util/regex).
    for (size_t i = why.find("invalid escape sequence"); i != std::string::npos && i + 1 < why.size(); ++i)
        if (why[i] == '\\' && why[i + 1] >= '1' && why[i + 1] <= '9')
            return err("0A000", "back references in regular expressions are not supported");
    for (const auto& [from, to] : words)
        if (why.find(from) != std::string::npos)
            return err("2201B", std::string("invalid regular expression: ") + to);
    return err("2201B", "invalid regular expression: " + why);
}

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
// regexp_matches: each match's groups as a text[] (the whole match where there are none), all of them with 'g'.
bool regexp_matches_rows(eval_context& cx, std::string_view s, std::string_view pattern, std::string_view flags,
                         std::vector<datum>& out, db_error& e);
void register_time(registry& r);
void register_catalog(registry& r);
void register_numfmt(registry& r);
void register_math(registry& r);
void register_types(registry& r);

inline std::string_view sv(const datum& d) { return d.s.view(); }

inline datum bytes_out(eval_context& cx, std::string s)
{
    datum d{};
    d.s = cx.out->own(std::move(s));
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
