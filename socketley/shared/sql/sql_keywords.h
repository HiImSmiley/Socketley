#pragma once
// Postgres' keyword classes, which decide where a word may stand as a name: the parser asks them of every word, the
// deparser to know which names to quote.
#include <algorithm>
#include <array>
#include <cstdint>
#include <string_view>

namespace socketley::sql::ast
{

enum class kw_class : uint8_t { none, unreserved, col_name, type_func_name, reserved };

namespace kw_detail
{

template <size_t N>
constexpr bool sorted(const std::array<std::string_view, N>& a)
{
    for (size_t i = 1; i < N; ++i)
        if (!(a[i - 1] < a[i]))
            return false;
    return true;
}

template <size_t N>
inline bool has(const std::array<std::string_view, N>& a, std::string_view w)
{
    return std::binary_search(a.begin(), a.end(), w);
}

inline constexpr std::array<std::string_view, 78> reserved{
    "all", "analyse", "analyze", "and", "any", "array", "as", "asc", "asymmetric", "both", "case", "cast", "check",
    "collate", "column", "constraint", "create", "current_catalog", "current_date", "current_role", "current_time",
    "current_timestamp", "current_user", "default", "deferrable", "desc", "distinct", "do", "else", "end", "except",
    "false", "fetch", "for", "foreign", "from", "grant", "group", "having", "in", "initially", "intersect", "into",
    "lateral", "leading", "limit", "localtime", "localtimestamp", "not", "null", "offset", "on", "only", "or", "order",
    "placing", "primary", "references", "returning", "select", "session_user", "some", "symmetric", "system_user",
    "table", "then", "to", "trailing", "true", "union", "unique", "user", "using", "variadic", "when", "where",
    "window", "with"};

inline constexpr std::array<std::string_view, 23> type_func_name{
    "authorization", "binary", "collation", "concurrently", "cross", "current_schema", "freeze", "full", "ilike",
    "inner", "is", "isnull", "join", "left", "like", "natural", "notnull", "outer", "overlaps", "right", "similar",
    "tablesample", "verbose"};

inline constexpr std::array<std::string_view, 63> col_name{
    "between", "bigint", "bit", "boolean", "char", "character", "coalesce", "dec", "decimal", "exists", "extract",
    "float", "greatest", "grouping", "inout", "int", "integer", "interval", "json", "json_array", "json_arrayagg",
    "json_exists", "json_object", "json_objectagg", "json_query", "json_scalar", "json_serialize", "json_table",
    "json_value", "least", "merge_action", "national", "nchar", "none", "normalize", "nullif", "numeric", "out",
    "overlay", "position", "precision", "real", "row", "setof", "smallint", "substring", "time", "timestamp", "treat",
    "trim", "values", "varchar", "xmlattributes", "xmlconcat", "xmlelement", "xmlexists", "xmlforest",
    "xmlnamespaces", "xmlparse", "xmlpi", "xmlroot", "xmlserialize", "xmltable"};

// The keywords that may follow an expression as its label only after AS.
inline constexpr std::array<std::string_view, 40> as_label{
    "array", "as", "char", "character", "create", "day", "except", "fetch", "filter", "for", "from", "grant", "group",
    "having", "hour", "ignore", "intersect", "into", "isnull", "limit", "minute", "month", "notnull", "offset", "on",
    "order", "over", "overlaps", "precision", "respect", "returning", "second", "to", "union", "varying", "where",
    "window", "with", "within", "without"};

// Unreserved words the parser reads as keywords where a name could also stand, which the deparser quotes.
inline constexpr std::array<std::string_view, 64> contextual{
    "absolute", "action", "always", "at", "breadth", "by", "cascade", "conflict", "constraints", "current", "cycle",
    "data", "day", "deferred", "depth", "double", "escape", "exclude", "first", "following", "generated", "groups",
    "hour", "identity", "immediate", "include", "inherit", "key", "last", "local", "locked", "match", "materialized",
    "minute", "month", "no", "nothing", "nowait", "nulls", "of", "ordinality", "others", "over", "overriding",
    "partial", "partition", "preceding", "range", "recursive", "restrict", "row", "rows", "second", "set", "share",
    "simple", "skip", "stored", "ties", "uescape", "unbounded", "within", "year", "zone"};

static_assert(sorted(reserved) && sorted(type_func_name) && sorted(col_name) && sorted(as_label) && sorted(contextual));

}   // namespace kw_detail

// The class of a word, already folded to lower case; none for a word that is no keyword, unreserved for one this
// parser reads as a keyword only in its place.
inline kw_class keyword_class(std::string_view w)
{
    if (kw_detail::has(kw_detail::reserved, w))
        return kw_class::reserved;
    if (kw_detail::has(kw_detail::type_func_name, w))
        return kw_class::type_func_name;
    if (kw_detail::has(kw_detail::col_name, w))
        return kw_class::col_name;
    if (kw_detail::has(kw_detail::contextual, w))
        return kw_class::unreserved;
    return kw_class::none;
}

// Whether a keyword may stand as an expression's label without AS.
inline bool bare_label(std::string_view w) { return !kw_detail::has(kw_detail::as_label, w); }

}   // namespace socketley::sql::ast
