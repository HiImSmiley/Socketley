#pragma once
// The planner's working parts, shared by db_plan.cpp (paths, joins, the tree) and db_plan_expr.cpp (expressions).
#include <functional>
#include <map>
#include <string_view>
#include <tuple>
#include <vector>

#include "db_bind_internal.h"
#include "db_plan.h"

namespace socketley::sql::db::detail
{

// Where a program finds what an expression names: a column of its node's input by (range entry, attno), a column of
// the outer row (a nested loop's outer side, a correlated subplan's arguments) by (levels up, range entry, attno),
// and expressions a node below already computed (group keys, aggregates, window calls) as input columns.
struct layout
{
    std::map<std::pair<uint16_t, uint16_t>, uint16_t> cols;
    std::map<std::tuple<uint16_t, uint16_t, uint16_t>, uint16_t> outer;
    std::vector<std::pair<const bound::expr*, uint16_t>> computed;
};

// A function and its result type as the programs point at them, kept for the life of the process.
const resolved* intern(const func_info* f, type_ref result);

class compiler
{
public:
    // How a sublink becomes a subplan and the instruction that calls it (db_plan.cpp's).
    using sublink_fn = std::function<bool(const bound::sublink&, compiler&, reg&)>;

    compiler(program& p, const layout& l, const zone* tz, plan_error& err, sublink_fn s)
        : m_p(p), m_l(l), m_tz(tz), m_err(err), m_sublink(std::move(s)) {}

    bool expr(const bound::expr& e, reg& out);
    reg new_reg(type_ref t);
    reg emit(instruction i);
    bool fail(std::string_view sqlstate, std::string message, ast::loc_t loc);
    program& prog() { return m_p; }

private:
    bool constant(const bound::constant& c, reg& out);
    bool null_of(type_ref t, reg& out);
    reg unary(opcode op, reg r, type_ref t);
    reg binary(opcode op, reg a, reg b, type_ref t, type_ref operand = {});
    void push(opcode op, reg r);
    void pop();
    void choose(reg into, reg from);

    program& m_p;
    const layout& m_l;
    const zone* m_tz;
    plan_error& m_err;
    sublink_fn m_sublink;
};

// `e` as a program over `l`.
bool compile(const bound::expr& e, const layout& l, const plan_options& o, plan_error& err, program& out,
             const compiler::sublink_fn& sublinks = {});

}   // namespace socketley::sql::db::detail
