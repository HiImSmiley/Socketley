#pragma once
// The planner's working parts, shared by db_plan.cpp (paths, joins, the tree) and db_plan_expr.cpp (expressions).
#include <functional>
#include <map>
#include <set>
#include <string_view>
#include <tuple>
#include <vector>

#include "db_bind_internal.h"
#include "db_collation.h"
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
    bool expr_of(const bound::expr& e, reg& out);
    // The registers whose collation came from an explicit COLLATE, which wins over an implicit one (Postgres' strength).
    std::map<reg, ast::loc_t> m_explicit_coll;   // and where its COLLATE is
    // The collation `args` are compared or combined by (Postgres' merge_collation_state): an explicit one wins, two
    // explicit ones refuse (42P21), two implicit ones conflict, which a comparison (`compares`) refuses (42P22).
    bool merge_collation(std::span<const reg> args, bool compares, ast::loc_t loc, uint32_t& coll, bool& expl,
                         ast::loc_t* coll_loc = nullptr);
    // `e` as a condition that keeps a row only where true: an AND, and a NOT IN, go on only over the rows still true,
    // as Postgres' qual list ends at a NULL or false conjunct.
    bool qual(const bound::expr& e, reg& out)
    {
        m_qual = true;
        return expr(e, out);
    }
    reg new_reg(type_ref t);
    reg emit(instruction i);
    bool fail(std::string_view sqlstate, std::string message, ast::loc_t loc);
    program& prog() { return m_p; }

private:
    bool constant(const bound::constant& c, reg& out);
    bool reads_now(type_ref t, std::string_view text);
    bool now_constant(const bound::constant& c, type_ref t, reg& out);
    bool null_of(type_ref t, reg& out);
    static bool null_constant(const bound::expr& e);   // NULL, under casts and strict calls
    bool domain_check(const bound::cast& c, reg value, reg& out);
public:
    // A domain's rule as domain_check runs it.
    bool domain_program_of(const bound::domain_rule& rule, bool elements, uint32_t position,
                           std::shared_ptr<domain_program>& out);
private:
    static bool reads_nothing(const bound::expr& e);   // no column, parameter, sublink, aggregate or non-immutable call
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
    bool m_qual{false};        // the node expr() takes next is a qual list's (see qual())
};

// Each direct subexpression of `e` (not into a sublink's query).
template <class F>
void each_child(const bound::expr& e, F&& f)
{
    const auto all = [&](const std::vector<bound::expr_ptr>& v) {
        for (const auto& x : v)
            if (x)
                f(*x);
    };
    switch (e.k)
    {
    case bound::kind::call: all(static_cast<const bound::call&>(e).args); break;
    case bound::kind::cast: f(*static_cast<const bound::cast&>(e).arg); break;
    case bound::kind::and_:
    case bound::kind::or_:
    case bound::kind::not_:
    case bound::kind::coalesce:
    case bound::kind::nullif:
    case bound::kind::greatest:
    case bound::kind::least:
    case bound::kind::array:
    case bound::kind::row:
    case bound::kind::grouping: all(static_cast<const bound::list&>(e).args); break;
    case bound::kind::case_:
    {
        const auto& c = static_cast<const bound::case_&>(e);
        for (const auto& [w, r] : c.whens)
        {
            f(*w);
            f(*r);
        }
        if (c.otherwise)
            f(*c.otherwise);
        break;
    }
    case bound::kind::null_test:
    case bound::kind::bool_test:
    case bound::kind::distinct:
    {
        const auto& t = static_cast<const bound::test&>(e);
        f(*t.arg);
        if (t.other)
            f(*t.other);
        break;
    }
    case bound::kind::in_list:
    case bound::kind::any_all:
    {
        const auto& q = static_cast<const bound::quantified&>(e);
        f(*q.left);
        all(q.items);
        if (q.array)
            f(*q.array);
        break;
    }
    case bound::kind::sublink:
        if (const auto& s = static_cast<const bound::sublink&>(e); s.test)
            f(*s.test);
        break;
    case bound::kind::subscript:
    {
        const auto& s = static_cast<const bound::subscript&>(e);
        f(*s.base);
        for (const auto& [lo, hi] : s.ranges)
        {
            if (lo)
                f(*lo);
            if (hi)
                f(*hi);
        }
        break;
    }
    case bound::kind::field: f(*static_cast<const bound::field&>(e).base); break;
    case bound::kind::aggregate:
    {
        const auto& a = static_cast<const bound::aggregate&>(e);
        all(a.args);
        if (a.filter)
            f(*a.filter);
        for (const auto& [x, d] : a.order)
            f(*x);
        break;
    }
    case bound::kind::window:
    {
        const auto& w = static_cast<const bound::window&>(e);
        all(w.args);
        if (w.filter)
            f(*w.filter);
        break;
    }
    default: break;
    }
}

// The columns the programs of one statement read, so a scan decodes no other: per query level its (rte, attno),
// and any column read from an outer level for every level, which over-counts and so stays safe.
struct column_reads
{
    std::vector<const void*> levels;   // the queries being planned, the innermost last
    std::set<std::tuple<const void*, uint16_t, uint16_t>> read;
    std::set<std::pair<uint16_t, uint16_t>> read_outer;
    void note(uint16_t levels_up, uint16_t rte, uint16_t attno)
    {
        if (levels_up == 0 && !levels.empty())
            read.insert({levels.back(), rte, attno});
        else
            read_outer.insert({rte, attno});
    }
};
// The statement whose programs are being compiled on this thread, while its planner runs; null outside one.
column_reads*& reads_being_noted();

// `e` as a program over `l`; a `qual` keeps a row only where true (compiler::qual).
bool compile(const bound::expr& e, const layout& l, const plan_options& o, plan_error& err, program& out,
             const compiler::sublink_fn& sublinks = {}, bool qual = false);

}   // namespace socketley::sql::db::detail
