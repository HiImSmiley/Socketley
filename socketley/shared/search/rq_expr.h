#pragma once
// The Redis Query Engine's expressions (FT.AGGREGATE's APPLY and FILTER, FT.HYBRID's): numbers, quoted strings,
// NULL, @properties and $parameters, arithmetic (+ - * / % ^), comparisons, && || !, and the functions -- string
// (upper lower substr strlen format split startswith contains matched_terms exists), math (abs ceil floor log log2
// exp sqrt), time (timefmt parsetime day hour minute month dayofweek dayofmonth dayofyear year monthofyear) and
// geodistance -- with Redis's values, number spelling and errors.
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "rq_index.h"

namespace socketley::search::rq
{

struct expr;

struct expr_deleter
{
    void operator()(expr* e) const;
};
using expr_ptr = std::unique_ptr<expr, expr_deleter>;

// `text` read into `out`; false with `err` Redis's whole error ("SEARCH_EXPR Syntax error at offset ...").
bool parse_expr(std::string_view text, const std::map<std::string, std::string>* params, expr_ptr& out, std::string& err);

// The @properties an expression reads, in the order it reads them.
void expr_props(const expr& e, std::vector<std::string>& out);

// What an expression reads a property from: the value, or false (with `err`) where the row has none.
struct expr_env
{
    std::function<bool(const std::string&, value&, std::string&)> prop;
    // The terms the row's document matched, for matched_terms().
    std::function<value(size_t)> matched;
};

bool eval_expr(const expr& e, expr_env& env, value& out, std::string& err);

// A value as a reply spells it: a number whole as an integer, else with twelve significant digits.
std::string num_text(double d);
// Whether a value is true (a FILTER keeps the row).
bool truthy(const value& v);
// A value read as a number, a string that spells one included.
bool to_num(const value& v, double& d);
// Values compared as SORTBY orders them: numbers by value, strings bytewise, a number before a string.
int compare_values(const value& a, const value& b);

}   // namespace socketley::search::rq
