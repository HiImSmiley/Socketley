#pragma once
// FT.AGGREGATE's pipeline of the Redis Query Engine: its arguments read into steps (LOAD, APPLY, FILTER, GROUPBY with
// its reducers, SORTBY, LIMIT) and the rows of a query's hits run through them as Redis pulls them, one at a time from
// the last step, so the total it reports counts what the steps read (a LIMIT without a sort stops the reading, a
// FILTER takes back what it drops, a GROUPBY counts its groups).
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "rq_expr.h"
#include "rq_index.h"

namespace socketley::search::rq
{

struct sort_key
{
    std::string prop;
    bool asc{true};
};

struct reducer
{
    std::string fn;      // lower case
    std::string prop;    // the property it reads, without its '@'; empty for COUNT
    std::string alias;
    double q{0.5};       // QUANTILE
    size_t sample{0};    // RANDOM_SAMPLE
    std::string by;      // FIRST_VALUE ... BY
    bool by_asc{true};
    // COLLECT
    std::vector<std::string> fields;
    bool all_fields{false};
    std::vector<sort_key> sort;
    int64_t off{0}, lim{-1};
    bool distinct{false};
};

struct agg_step
{
    enum class kind : uint8_t { load, apply, filter, group, sort, limit };
    kind k{kind::load};
    // LOAD: the identifiers and the names they load as; `all` for LOAD *.
    std::vector<std::pair<std::string, std::string>> loads;
    bool all{false};
    // APPLY, FILTER.
    expr_ptr e;
    std::string text, alias;
    // GROUPBY.
    std::vector<std::string> props;
    std::vector<reducer> reducers;
    // SORTBY.
    std::vector<sort_key> keys;
    int64_t max{-1};
    // LIMIT.
    int64_t off{0}, num{0};
};

struct agg_request
{
    std::string query;
    bool verbatim{false}, nostopwords{false}, addscores{false}, withcursor{false}, inorder{false};
    int64_t cursor_count{-1}, maxidle{-1}, timeout{-1};
    int slop{-1};
    int dialect{0};   // 0: the default
    std::map<std::string, std::string> params;
    std::string scorer, language, format;
    std::vector<agg_step> steps;
};

// FT.AGGREGATE's arguments (`a[0]` the verb, `a[1]` the index, `a[2]` the query) read into `r`; false with `err`
// Redis's whole error.  `known` the properties a document gives without a LOAD (the schema's fields).
bool parse_aggregate(const std::string_view* a, int n, agg_request& r, std::string& err);

// GROUPBY and the reducers, SORTBY, LIMIT, APPLY, FILTER and LOAD from `a[i]` on, for FT.HYBRID's tail: false with
// `err` where a word is none of them (`i` then at it).
bool parse_agg_step(const std::string_view* a, int n, int& i, std::vector<agg_step>& steps,
                    const std::map<std::string, std::string>* params, std::string& err);

struct agg_row
{
    std::vector<std::pair<std::string, value>> p;
    int64_t hit{-1};
    const value* get(std::string_view name) const;
    void set(const std::string& name, value v);
};

// Where the rows come from: the query's hits in the order Redis reads them.
struct agg_input
{
    size_t n{0};
    // A property of hit `i` as a reference to it reads it (a SORTABLE field from its sort vector, else from the
    // document): false where the document has none.
    std::function<bool(size_t i, const std::string& prop, value& out)> field;
    // An identifier LOAD names (a field of the document, or a JSONPath): false where it has none.
    std::function<bool(size_t i, const std::string& ident, value& out)> load;
    // Every field of the document, for LOAD *.
    std::function<void(size_t i, std::vector<std::pair<std::string, value>>& out)> load_all;
    // The hit's score (ADDSCORES) and the terms it matched (matched_terms()).
    std::function<double(size_t i)> score;
    std::function<value(size_t i, size_t max)> matched;
    // Properties every row has before any step: the schema's fields by name.
    std::function<bool(const std::string& prop)> known;
    // What a hit brings to its row before the steps (a KNN's distance).
    std::function<void(size_t i, agg_row& row)> seed;
    // Where set, the properties an APPLY or FILTER may name before any LOAD, in place of `known`.
    std::function<bool(const std::string& prop)> expr_known;
    // Where set, the document id of hit `i`, which orders rows a SORTBY finds equal; else the hit's index does.
    std::function<uint64_t(size_t i)> id;
    // Where set, whether LOAD reads an identifier from the document rather than from the hit's sort vector.
    std::function<bool(const std::string& ident)> from_doc;
};

struct agg_output
{
    std::vector<agg_row> rows;
    uint64_t total{0};
    // WITHCURSOR's reads, in order: the rows each gives and the total it reports.
    struct chunk
    {
        size_t rows{0};
        uint64_t total{0};
        // The error a later read meets in place of its rows, where the pipeline failed then.
        std::string err;
    };
    std::vector<chunk> chunks;
};

// The pipeline run over `in`; false with `err` Redis's whole error (a property no step gives, an expression's).
bool run_aggregate(const agg_request& r, agg_input& in, agg_output& out, std::string& err);

// The steps' references checked before a row is read: false with `err` where one names a property nothing gives.
bool check_aggregate(const agg_request& r, agg_input& in, std::string& err);

}   // namespace socketley::search::rq
