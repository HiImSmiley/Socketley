#pragma once
// A catalog expression as Postgres' ruleutils prints it (pg_get_expr, pg_get_constraintdef, so psql's \d and pg_dump):
// constants labelled with their types, implicit casts shown under operators and calls, parentheses around every
// operator or, pretty, only where precedence needs them.
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "db_bind.h"

namespace socketley::sql::db
{

struct rule_context
{
    const catalog_view* catalog{nullptr};
    const zone* tz{nullptr};
    // A reg* constant (its OID as text) as its out function writes it: regclassout, regtypeout ...
    std::function<std::string(type_oid, const std::string&)> reg_out;
    const std::vector<std::string>* search_path{nullptr};   // what a type or relation is named against
    bool pretty{false};
    bool domain_value{false};   // the relation is a domain's, its one column printed as VALUE
};

// `e` bound over `rel` as range entry 0; none for an expression it cannot print, whose stored text then stands.
std::optional<std::string> rule_text(const bound::expr& e, const relation_desc& rel, const rule_context& cx);

}   // namespace socketley::sql::db
