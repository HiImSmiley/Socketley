// The planner: access paths from WHERE's conjuncts, joins by index lookup, hash or loop, aggregation, windows,
// DISTINCT, ORDER BY with LIMIT, set operations, CTEs, sublinks as subplans, and the changes with their target tables.
#include <algorithm>
#include <bit>
#include <cctype>
#include <functional>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>

#include "db_jsonpath.h"
#include "db_gist.h"
#include "db_gist_tree.h"
#include "db_pgcatalog.h"
#include "db_plan_internal.h"
#include "db_partition.h"
#include "db_plpgsql.h"
#include "db_regex.h"
#include "db_stats.h"
#include "db_trigger.h"
#include "db_uca900.h"

namespace socketley::sql::db
{

namespace detail
{

namespace
{

// Whether Postgres has a hash opclass for `t`, an array's or a composite's by its parts.
bool hashable(type_oid t)
{
    switch (t)
    {
    case types::bit:
    case types::varbit:
    case types::money:
    case types::json:
    case types::xml:
    case types::jsonpath:
    case types::cstring:
        return false;
    default:
        break;
    }
    if (const type_info* ti = type_of(t); ti && ti->element)
        return hashable(ti->element);
    if (const auto sh = composite_of(t))
        for (const type_ref& f : sh->types)
            if (!hashable(f.oid))
                return false;
    return true;
}

template <class T, class... A>
std::unique_ptr<T> make(A&&... a)
{
    return std::make_unique<T>(std::forward<A>(a)...);
}

// Postgres' default selectivities, before ANALYZE has given better ones.
constexpr double default_rows = 1000;
constexpr double eq_selectivity = 0.005;
constexpr double range_selectivity = 1.0 / 3;
constexpr double other_selectivity = 0.5;

// Whether two collations order alike: the same one, or both the bytes.
bool same_collation(uint32_t a, uint32_t b)
{
    return a == b || (bytewise_collation(a) && bytewise_collation(b));
}

// The collation a call's value takes as the compiler merges it from its arguments (explicit wins, two implicit ones
// conflict), so a bound's key is encoded as the index expression's entries are.
uint32_t implicit_collation(const bound::expr& e)
{
    if (!collatable(e.type.oid) || e.type.coll || e.k != bound::kind::call)
        return collatable(e.type.oid) ? e.type.coll : 0;
    uint32_t c = 0;
    bool expl = false;
    for (const auto& a : static_cast<const bound::call&>(e).args)
    {
        const uint32_t y = implicit_collation(*a);
        if (!y || expl)
            continue;
        if (a->explicit_coll)
            c = y, expl = true;
        else if (!c)
            c = y;
        else if (c != y)
            c = collations::conflict;
    }
    return c;
}

double times_other(double rows, size_t n)
{
    return std::max(1.0, rows * std::pow(other_selectivity, static_cast<double>(n)));
}

// The range entries of this level an expression reads; `opaque` when a sublink in it may read more.
void rtes_of(const bound::expr& e, std::set<uint16_t>& out, bool& opaque)
{
    if (e.k == bound::kind::column)
    {
        if (const auto& c = static_cast<const bound::column&>(e); c.levels_up == 0)
            out.insert(c.rte);
        return;
    }
    if (e.k == bound::kind::sublink)
        opaque = true;
    each_child(e, [&](const bound::expr& x) { rtes_of(x, out, opaque); });
}

// Whether the expression reads a table's row id (ctid), which only its scan gives.
bool reads_row_id(const bound::expr& e)
{
    if (e.k == bound::kind::column)
        return static_cast<const bound::column&>(e).attno == 0;
    bool found = false;
    each_child(e, [&](const bound::expr& x) { found = found || reads_row_id(x); });
    return found;
}

// Whether the expression reads column `attno` of `rte` at its own level.
bool reads_column(const bound::expr& e, uint16_t rte, uint16_t attno)
{
    if (e.k == bound::kind::column)
    {
        const auto& c = static_cast<const bound::column&>(e);
        return c.levels_up == 0 && c.rte == rte && c.attno == attno;
    }
    bool found = false;
    each_child(e, [&](const bound::expr& x) { found = found || reads_column(x, rte, attno); });
    return found;
}

// The predicate reads only range entries of `in` (and at least one), and no sublink.
bool reads_only(const bound::expr& e, const std::set<uint16_t>& in)
{
    std::set<uint16_t> used;
    bool opaque = false;
    rtes_of(e, used, opaque);
    return !opaque && !used.empty() && std::all_of(used.begin(), used.end(), [&](uint16_t u) { return in.count(u) > 0; });
}

// The set-returning calls of a select list, outermost first; one inside another's arguments is set in `nested`.
void srfs_in(const bound::expr& e, std::vector<const bound::call*>& out, bool& nested, bool inside = false)
{
    if (e.k == bound::kind::sublink || e.k == bound::kind::aggregate || e.k == bound::kind::window)
        return;
    if (e.k == bound::kind::call)
    {
        const auto& c = static_cast<const bound::call&>(e);
        if (c.func && c.func->set_returning)
        {
            if (inside)
                nested = true;
            else
                out.push_back(&c);
            each_child(e, [&](const bound::expr& x) { srfs_in(x, out, nested, true); });
            return;
        }
    }
    each_child(e, [&](const bound::expr& x) { srfs_in(x, out, nested, inside); });
}

// A program that reads column `i` of the outer row (a nested loop's inner side reading its outer one).
program outer_program(uint16_t i, type_ref t)
{
    program p;
    p.regs.push_back(t);
    instruction ins;
    ins.op = opcode::outer;
    ins.b = i;
    ins.type = t;
    p.code.push_back(std::move(ins));
    p.type = t;
    return p;
}

void groupings_in(const bound::expr& e, std::vector<const bound::list*>& out)
{
    if (e.k == bound::kind::grouping)
    {
        out.push_back(static_cast<const bound::list*>(&e));
        return;
    }
    each_child(e, [&](const bound::expr& x) { groupings_in(x, out); });
}

void windows_in(const bound::expr& e, std::vector<const bound::window*>& out)
{
    if (e.k == bound::kind::window)
    {
        out.push_back(static_cast<const bound::window*>(&e));
        return;
    }
    each_child(e, [&](const bound::expr& x) { windows_in(x, out); });
}

// The columns a query and its nested ones read from the levels around it: `depth` levels below the caller, a
// column `levels_up` L reads the caller's level L - depth.
using outer_key = std::tuple<uint16_t, uint16_t, uint16_t>;
void outer_refs(const query& q, uint16_t depth, std::map<outer_key, type_ref>& out);

void outer_refs(const bound::expr& e, uint16_t depth, std::map<outer_key, type_ref>& out)
{
    if (e.k == bound::kind::column)
    {
        const auto& c = static_cast<const bound::column&>(e);
        if (c.levels_up >= depth)
            out.emplace(outer_key{static_cast<uint16_t>(c.levels_up - depth), c.rte, c.attno}, c.type);
        return;
    }
    if (e.k == bound::kind::sublink)
        outer_refs(*static_cast<const bound::sublink&>(e).sub, static_cast<uint16_t>(depth + 1), out);
    // An outer level's aggregate or GROUPING is one of that level's columns; its arguments are that level's.
    const auto outer_call = [&](uint16_t levels_up, uint16_t id) {
        if (levels_up >= depth)
            out.emplace(outer_key{static_cast<uint16_t>(levels_up - depth), bound::outer_column, id}, e.type);
    };
    if (e.k == bound::kind::aggregate && static_cast<const bound::aggregate&>(e).levels_up)
        return outer_call(static_cast<const bound::aggregate&>(e).levels_up, static_cast<const bound::aggregate&>(e).outer_id);
    if (e.k == bound::kind::grouping && static_cast<const bound::list&>(e).levels_up)
        return outer_call(static_cast<const bound::list&>(e).levels_up, static_cast<const bound::list&>(e).outer_id);
    each_child(e, [&](const bound::expr& x) { outer_refs(x, depth, out); });
}

void outer_refs(const query& q, uint16_t depth, std::map<outer_key, type_ref>& out)
{
    const auto one = [&](const bound::expr_ptr& e) {
        if (e)
            outer_refs(*e, depth, out);
    };
    if (q.set_left)
    {
        outer_refs(*q.set_left, depth, out);
        outer_refs(*q.set_right, depth, out);
    }
    for (const auto& t : q.targets)
        one(t.e);
    for (const auto& t : q.outer_owned)
        one(t.second);
    for (const auto& t : q.returning)
        one(t.e);
    one(q.from.where);
    one(q.having);
    one(q.limit);
    one(q.offset);
    for (const auto& w : q.windows)
    {
        one(w.start_offset);
        one(w.end_offset);
    }
    for (const auto& [c, v] : q.set)
        one(v);
    for (const auto& r : q.rtable)
    {
        one(r.quals);
        for (const auto& row : r.values)
            for (const auto& v : row)
                one(v);
        for (const auto& f : r.functions)
            one(f);
        // A lateral subquery sees this level; any other in FROM sees the level around it, as this one does.
        if (r.sub && r.t == range_entry::type::subquery)
            outer_refs(*r.sub, static_cast<uint16_t>(r.lateral ? depth + 1 : depth), out);
    }
    for (const auto& c : q.ctes)
        outer_refs(*c.q, static_cast<uint16_t>(depth + 1), out);
}

// WHERE's AND split into its conjuncts.
void conjuncts(const bound::expr* e, std::vector<const bound::expr*>& out)
{
    if (!e)
        return;
    if (e->k == bound::kind::and_)
    {
        for (const auto& a : static_cast<const bound::list&>(*e).args)
            conjuncts(a.get(), out);
        return;
    }
    out.push_back(e);
}

bool integer_family(type_oid t)
{
    return t == types::int2 || t == types::int4 || t == types::int8 || t == types::oid;
}

// text and varchar: the same bytes in a key and the same order (bpchar's trailing blanks set it apart).
bool text_family(type_oid t)
{
    return t == types::text || t == types::varchar;
}

// A value the key of column `col` may be built from: the same type, or two integers or two of text and varchar
// (db_keys writes them alike).
bool key_compatible(type_oid value, type_oid col)
{
    return value == col || (integer_family(value) && integer_family(col)) || (text_family(value) && text_family(col));
}

// The column under a relabel between text and varchar (varchar_col = 'x' binds as (varchar_col)::text = 'x'), as
// Postgres' binary-coercible RelabelType leaves an index usable; else `e` itself.
const bound::expr& under_relabel(const bound::expr& e)
{
    if (e.k != bound::kind::cast)
        return e;
    const auto& c = static_cast<const bound::cast&>(e);
    // Only to text without a typmod: a cast to varchar(n) may cut the value.
    if (c.domain || !c.arg || c.arg->k != bound::kind::column || c.type.oid != types::text || c.type.typmod >= 0 ||
        !text_family(c.arg->type.oid))
        return e;
    return *c.arg;
}

// `col op value` with a bare column of `rte` on one side and nothing of `rte` on the other: the column, the operator
// as seen from the column, the other side.
struct key_pred
{
    size_t pred{0};
    uint16_t attno{0};
    std::string op;
    const bound::expr* value{nullptr};
    // A COLLATE on either side and its collation, which relation_access holds to the key's.
    bool explicit_coll{false};
    uint32_t coll{0};
};

// `exprs` are the expressions index parts are over, already at `rte`: one on a side is the column `first + its place`.
bool as_key_pred(const bound::expr& e, uint16_t rte, key_pred& out, std::span<const bound::expr_ptr> exprs = {},
                 uint16_t first = 0)
{
    if (e.k != bound::kind::call)
        return false;
    const auto& c = static_cast<const bound::call&>(e);
    if (c.args.size() != 2 || (c.op != "=" && c.op != "<" && c.op != "<=" && c.op != ">" && c.op != ">="))
        return false;
    for (size_t side = 0; side < 2; ++side)
    {
        const bound::expr& col = under_relabel(*c.args[side]);
        const bound::expr& other = *c.args[1 - side];
        uint16_t attno = 0;
        if (col.k == bound::kind::column)
        {
            const auto& cc = static_cast<const bound::column&>(col);
            if (cc.levels_up != 0 || cc.rte != rte)
                continue;
            attno = cc.attno;
        }
        else
            for (size_t j = 0; j < exprs.size() && !attno; ++j)
                if (exprs[j] && same(col, *exprs[j]))
                    attno = static_cast<uint16_t>(first + j);
        if (!attno)
            continue;
        std::set<uint16_t> used;
        bool opaque = false;
        rtes_of(other, used, opaque);
        if (used.count(rte) || opaque)
            continue;
        if (!key_compatible(other.type.oid, col.type.oid))
            continue;
        out.explicit_coll = collatable(col.type.oid) && (col.explicit_coll || other.explicit_coll);
        out.coll = out.explicit_coll ? (other.explicit_coll ? other : col).type.coll : 0;
        out.attno = attno;
        out.value = &other;
        out.op = c.op;
        if (side == 1)
            out.op = c.op == "<" ? ">" : c.op == "<=" ? ">=" : c.op == ">" ? "<" : c.op == ">=" ? "<=" : c.op;
        return true;
    }
    return false;
}

// A condition a GIN index's column part serves: `column op value`, or the value on the left of a commutable one.
struct gin_cond
{
    size_t pred{0};
    uint8_t part{0};
    gin::opclass cls{};
    std::string op;
    const bound::expr* value{nullptr};
    type_oid type{0};
};

// An index with a part over an expression rather than a column.
bool expression_index(const index_desc& x)
{
    return std::any_of(x.columns.begin(), x.columns.end(), [](int16_t c) { return c == 0; });
}

// The collation an index part keys by: its COLLATE's, else `own`, its column's or expression's.
uint32_t part_collation(const index_desc& x, size_t k, uint32_t own, const bind_context* cx)
{
    if (k >= x.collation.size() || x.collation[k].empty())
        return own;
    if (const predefined_collation* p = predefined_collation_named(x.collation[k]))
        return p->id;
    ast::qname n;
    n.parts.push_back(x.collation[k]);
    oid id = 0;
    return cx && collation_named(*cx, n, id) ? id : own;
}

// Whether a part of `x` keys by a COLLATE of its own: its keys are in an order no read takes yet.
bool keyed_otherwise(const relation_desc& r, const index_desc& x, const bind_context* cx)
{
    for (size_t k = 0; k < x.columns.size() && k < x.collation.size(); ++k)
        if (!x.collation[k].empty() &&
            (x.columns[k] <= 0 ||
             !same_collation(part_collation(x, k, 0, cx), r.columns[static_cast<size_t>(x.columns[k] - 1)].type.coll)))
            return true;
    return false;
}

// An index expression bound alone, its columns moved to the query's range entry `rte`; the tree is its own.
void move_to_rte(const bound::expr& e, uint16_t rte)
{
    if (e.k == bound::kind::column)
        if (auto& c = const_cast<bound::column&>(static_cast<const bound::column&>(e)); c.levels_up == 0)
            c.rte = rte;
    each_child(e, [rte](const bound::expr& x) { move_to_rte(x, rte); });
}

// `exprs` holds an expression part's bound expression at its place, null for a column's.
bool as_gin_cond(const bound::expr& e, uint16_t rte, const index_desc& x, std::span<const gin::opclass> classes,
                 std::span<const bound::expr_ptr> exprs, gin_cond& out)
{
    if (e.k != bound::kind::call)
        return false;
    const auto& c = static_cast<const bound::call&>(e);
    if (c.args.size() != 2 || !c.args[0] || !c.args[1])
        return false;
    for (size_t side = 0; side < 2; ++side)
    {
        const bound::expr& col = *c.args[side];
        const bound::expr& other = *c.args[1 - side];
        const auto* cc = col.k == bound::kind::column ? &static_cast<const bound::column&>(col) : nullptr;
        if (cc && (cc->levels_up != 0 || cc->rte != rte))
            continue;
        // A Lua class's operator is read only with its column on the left, its commutator unknown here.
        if (c.op.empty() && (c.user_op.empty() || side == 1))
            continue;
        std::string op = c.op.empty() ? c.user_op : c.op;
        if (side == 1)
        {
            // The value on the left: the operator that reads the column first, where there is one.
            static constexpr std::pair<std::string_view, std::string_view> flipped[] = {
                {"@>", "<@"}, {"<@", "@>"}, {"&&", "&&"}, {"=", "="}, {"~=", "~="}, {"<<", ">>"}, {">>", "<<"},
                {"<<|", "|>>"}, {"|>>", "<<|"}, {"<^", ">^"}, {">^", "<^"}, {"-|-", "-|-"}};
            const auto f = std::find_if(std::begin(flipped), std::end(flipped), [&](const auto& p) { return p.first == op; });
            if (f == std::end(flipped))
                continue;
            op = f->second;
        }
        std::set<uint16_t> used;
        bool opaque = false;
        rtes_of(other, used, opaque);
        if (used.count(rte) || opaque)
            continue;
        for (size_t k = 0; k < x.columns.size() && k < classes.size(); ++k)
        {
            const bool part = cc ? x.columns[k] == static_cast<int16_t>(cc->attno)
                                 : k < exprs.size() && exprs[k] && same(col, *exprs[k]);
            if (!part || !gin::operator_serves(classes[k], op))
                continue;
            // The value's type is the one the class reads: the column's, text for ?, text[] for ?| and ?&, jsonpath.
            if (gist::is_gist(classes[k]))
            {
                if (!gist::accepts(classes[k], op, col.type.oid, other.type.oid))
                    continue;
            }
            else
            {
                const type_oid want = op == "?" ? types::text : op == "?|" || op == "?&" ? types::text_array
                                    : op == "@?" || op == "@@"           ? types::jsonpath
                                                                         : col.type.oid;
                if (other.type.oid != want)
                    continue;
            }
            out.part = static_cast<uint8_t>(k);
            out.cls = classes[k];
            out.op = std::move(op);
            out.value = &other;
            out.type = other.type.oid;
            return true;
        }
    }
    return false;
}

// The fixed start of a LIKE pattern: its characters up to the first wildcard, a backslash taking the next one as
// itself; false for a pattern that ends in a lone backslash, which LIKE refuses.
bool like_prefix(std::string_view pat, std::string& out)
{
    for (size_t i = 0; i < pat.size(); ++i)
    {
        if (pat[i] == '%' || pat[i] == '_')
            return true;
        if (pat[i] == '\\' && ++i == pat.size())
            return false;
        out += pat[i];
    }
    return true;
}

// The fixed start of an anchored regular expression ('^abc...'), as Postgres' regex_fixed_prefix takes it: the
// characters after ^ up to the first operator, the last one dropped when a quantifier that allows none follows; none
// when an alternative at the top (^ab|cd) lets a match start elsewhere.
bool regex_prefix(std::string_view pat, std::string& out)
{
    if (pat.size() < 2 || pat[0] != '^')
        return false;
    int depth = 0;
    for (size_t i = 0; i < pat.size(); ++i)
    {
        const char ch = pat[i];
        if (ch == '\\')
            ++i;
        else if (ch == '[')
        {
            // A bracket expression to its closing ], which may come first in it ([]a] or [^]a]) or be named ([:x:]).
            size_t j = i + 1;
            if (j < pat.size() && pat[j] == '^')
                ++j;
            if (j < pat.size() && pat[j] == ']')
                ++j;
            while (j < pat.size() && pat[j] != ']')
            {
                if (pat[j] == '[' && j + 1 < pat.size() && (pat[j + 1] == ':' || pat[j + 1] == '.' || pat[j + 1] == '='))
                {
                    const size_t end = pat.find(std::string{pat[j + 1], ']'}, j + 2);
                    if (end == std::string_view::npos)
                        return false;
                    j = end + 2;
                    continue;
                }
                ++j;
            }
            i = j;
        }
        else if (ch == '(')
            ++depth;
        else if (ch == ')')
            --depth;
        else if (ch == '|' && depth == 0)
            return false;
    }
    size_t i = 1;
    while (i < pat.size() && !std::strchr("^$.[]()*+?{}|\\", pat[i]))
        ++i;
    out.assign(pat.substr(1, i - 1));
    if (i < pat.size() && std::strchr("*?{", pat[i]) && !out.empty())
    {
        // The last character, all its bytes, is optional.
        while (!out.empty() && (static_cast<uint8_t>(out.back()) & 0xC0) == 0x80)
            out.pop_back();
        if (!out.empty())
            out.pop_back();
    }
    return true;
}

// `col LIKE 'abc%'` or `col ~ '^abc'` on a text or varchar column of `rte` with a constant pattern: the column as
// written and the pattern's fixed prefix, which bounds the column's range under the C collation every text here
// compares in (Postgres' match_pattern_prefix).
struct prefix_pred
{
    uint16_t attno{0};
    type_ref type;
    const bound::expr* col{nullptr};
    std::string prefix;
    // MySQL's _ai_ci column: its bounds are text whose weights bound the prefix's, the upper one empty for none.
    bool weighed{false};
    std::string upper;
};

bool as_prefix_pred(const bound::expr& e, uint16_t rte, prefix_pred& out)
{
    if (e.k != bound::kind::call)
        return false;
    const auto& c = static_cast<const bound::call&>(e);
    if (c.args.size() != 2 || (c.op != "~" && c.op != "~~") || c.args[1]->k != bound::kind::constant)
        return false;
    const auto& pat = static_cast<const bound::constant&>(*c.args[1]);
    if (pat.null || !(text_family(pat.type.oid) || ci_text(pat.type.oid)))
        return false;
    const bound::expr* col = &under_relabel(*c.args[0]);
    // A column without case (citext, MySQL's _ci) keeps its keys folded: its LIKE's prefix folded bounds them too.
    const bool ci = ci_text(col->type.oid);
    if (col->k != bound::kind::column || !(text_family(col->type.oid) || (ci && c.op == "~~")))
        return false;
    const auto& cc = static_cast<const bound::column&>(*col);
    if (cc.levels_up != 0 || cc.rte != rte)
        return false;
    // A pattern's prefix bounds bytes; a column in another collation keeps its keys in that one's order.
    if (!ci && (!bytewise_collation(col->type.coll) || col->explicit_coll ||
                (c.args[1]->explicit_coll && !bytewise_collation(c.args[1]->type.coll))))
        return false;
    out.prefix.clear();
    if (c.op == "~~" ? !like_prefix(pat.text, out.prefix) : !regex_prefix(pat.text, out.prefix))
        return false;
    out.weighed = col->type.oid == types::text_ai_ci;
    out.upper.clear();
    if (out.weighed)
    {
        // The index keys the bounds as it keys its rows; an l or L may join what follows it, so the prefix ends before.
        while (!out.prefix.empty() && (out.prefix.back() | 0x20) == 'l')
            out.prefix.pop_back();
        if (!out.prefix.empty() && !uca900_upper(out.prefix, out.upper))
            out.upper.clear();
    }
    else if (ci)
    {
        std::string folded;
        const std::string_view k = ci_key(col->type.oid, out.prefix, folded);
        out.prefix.assign(k);
    }
    if (out.prefix.empty())
        return false;
    if (c.op == "~")
    {
        // A pattern that does not compile keeps its error for the scan, which no empty range may skip.
        std::shared_ptr<const are::program> prog;
        std::string why;
        if (!are::compile(pat.text, are::flags{}, prog, why))
            return false;
    }
    out.attno = cc.attno;
    out.type = {col->type.oid, -1};
    out.col = c.args[0].get();
    return true;
}

// A copy of `e` with each column of `rte` at this level replaced by a copy of that target's expression, and the
// columns of outer levels moved `shift` further out; null for what cannot be copied (sublinks, aggregates, windows,
// a volatile call), which then stays where it is.
bound::expr_ptr substitute(const bound::expr& e, int rte, const std::vector<target_entry>* targets, int shift)
{
    bound::expr_ptr out;
    const auto all = [&](const std::vector<bound::expr_ptr>& from, std::vector<bound::expr_ptr>& to) {
        for (const auto& x : from)
        {
            bound::expr_ptr c = x ? substitute(*x, rte, targets, shift) : nullptr;
            if (x && !c)
                return false;
            to.push_back(std::move(c));
        }
        return true;
    };
    const auto one = [&](const bound::expr_ptr& from, bound::expr_ptr& to) {
        if (!from)
            return true;
        to = substitute(*from, rte, targets, shift);
        return to != nullptr;
    };
    switch (e.k)
    {
    case bound::kind::column:
    {
        const auto& c = static_cast<const bound::column&>(e);
        if (c.levels_up == 0 && static_cast<int>(c.rte) == rte)
        {
            if (!targets || c.attno == 0 || c.attno > targets->size())
                return nullptr;
            // The target is the subquery's own, at its own level: no further substitution.
            return substitute(*(*targets)[c.attno - 1u].e, -1, nullptr, 0);
        }
        auto x = std::make_unique<bound::column>(c);
        if (x->levels_up > 0)
            x->levels_up = static_cast<uint16_t>(x->levels_up + shift);
        out = std::move(x);
        break;
    }
    case bound::kind::constant: out = std::make_unique<bound::constant>(static_cast<const bound::constant&>(e)); break;
    case bound::kind::param: out = std::make_unique<bound::param>(static_cast<const bound::param&>(e)); break;
    case bound::kind::call:
    {
        const auto& c = static_cast<const bound::call&>(e);
        if (c.func && c.func->vol == volatility::volatile_)
            return nullptr;
        auto x = std::make_unique<bound::call>();
        x->func = c.func;
        x->op = c.op;
        if (!all(c.args, x->args))
            return nullptr;
        out = std::move(x);
        break;
    }
    case bound::kind::cast:
    {
        const auto& c = static_cast<const bound::cast&>(e);
        auto x = std::make_unique<bound::cast>();
        x->how = c.how;
        x->explicit_ = c.explicit_;
        x->domain = c.domain;
        x->domain_elements = c.domain_elements;
        x->domain_position = c.domain_position;
        if (!one(c.arg, x->arg))
            return nullptr;
        out = std::move(x);
        break;
    }
    case bound::kind::and_:
    case bound::kind::or_:
    case bound::kind::not_:
    case bound::kind::coalesce:
    case bound::kind::nullif:
    case bound::kind::greatest:
    case bound::kind::least:
    case bound::kind::array:
    case bound::kind::grouping:
    {
        auto x = std::make_unique<bound::list>(e.k);
        if (!all(static_cast<const bound::list&>(e).args, x->args))
            return nullptr;
        out = std::move(x);
        break;
    }
    case bound::kind::case_:
    {
        const auto& c = static_cast<const bound::case_&>(e);
        auto x = std::make_unique<bound::case_>();
        for (const auto& [w, r] : c.whens)
        {
            bound::expr_ptr cw, cr;
            if (!one(w, cw) || !one(r, cr))
                return nullptr;
            x->whens.emplace_back(std::move(cw), std::move(cr));
        }
        if (!one(c.otherwise, x->otherwise))
            return nullptr;
        out = std::move(x);
        break;
    }
    case bound::kind::null_test:
    case bound::kind::bool_test:
    case bound::kind::distinct:
    {
        const auto& t = static_cast<const bound::test&>(e);
        auto x = std::make_unique<bound::test>(e.k);
        x->cmp = t.cmp;
        x->negated = t.negated;
        x->w = t.w;
        if (!one(t.arg, x->arg) || !one(t.other, x->other))
            return nullptr;
        out = std::move(x);
        break;
    }
    case bound::kind::in_list:
    case bound::kind::any_all:
    {
        const auto& q = static_cast<const bound::quantified&>(e);
        auto x = std::make_unique<bound::quantified>(e.k);
        x->cmp = q.cmp;
        x->all = q.all;
        x->op = q.op;
        if (!one(q.left, x->left) || !all(q.items, x->items) || !one(q.array, x->array))
            return nullptr;
        out = std::move(x);
        break;
    }
    case bound::kind::field:
    {
        const auto& f = static_cast<const bound::field&>(e);
        auto x = std::make_unique<bound::field>();
        x->attno = f.attno;
        x->name = f.name;
        if (!one(f.base, x->base))
            return nullptr;
        out = std::move(x);
        break;
    }
    default:
        return nullptr;
    }
    out->type = e.type;
    out->loc = e.loc;
    out->explicit_coll = e.explicit_coll;
    out->coll_loc = e.coll_loc;
    return out;
}

// A partitioned target's expression with its tableoid the leaf's oid; null for what cannot be copied.
bound::expr_ptr with_leaf_oid(const bound::expr& e, const range_entry& t, uint16_t rte, uint32_t leaf)
{
    std::vector<target_entry> targets(t.tableoid_attno);
    for (size_t k = 0; k < targets.size(); ++k)
    {
        if (k + 1 == t.tableoid_attno)
        {
            auto n = std::make_unique<bound::constant>();
            n->text = std::to_string(leaf);
            n->type = {types::oid, -1};
            targets[k].e = std::move(n);
            continue;
        }
        auto col = std::make_unique<bound::column>();
        col->rte = rte;
        col->attno = static_cast<uint16_t>(k + 1);
        col->type = t.types[k];
        targets[k].e = std::move(col);
    }
    return substitute(e, rte, &targets, 0);
}

// WHERE conditions on a subquery's output may go into it when that keeps their meaning: no LIMIT, no grouping, no
// windows, no DISTINCT, no set operation.
bool pushdown_safe(const query& q)
{
    return !q.set_op && !q.limit && !q.offset && !q.has_aggregates && q.group_by.empty() && !q.has_windows &&
           !q.distinct && q.distinct_on.empty() && q.locks.empty();
}

// A constant's text form, for the statistics; none for anything else.
std::optional<std::string> constant_text(const bound::expr& e)
{
    if (e.k != bound::kind::constant || static_cast<const bound::constant&>(e).null)
        return std::nullopt;
    return static_cast<const bound::constant&>(e).text;
}

// A type as EXPLAIN's casts show it: format_type's name (text[], character varying), as ruleutils writes a Const.
std::string type_name(type_ref t)
{
    return format_type(t.oid, t.typmod);
}

uint16_t width_of(const std::vector<type_ref>& v)
{
    uint32_t w = 0;
    for (const type_ref t : v)
    {
        const type_info* i = type_of(t.oid);
        w += i && i->length > 0 ? static_cast<uint32_t>(i->length) : 32;
    }
    return static_cast<uint16_t>(std::min<uint32_t>(w, UINT16_MAX));
}

}   // namespace

// One relation or join planned: its node, where its columns are, what it is estimated to give.
struct rel_plan
{
    node_ptr n;
    layout l;
    double rows{default_rows};
    std::set<uint16_t> rtes;
    uint16_t width{0};
    int base_rte{-1};                          // a relation alone, which a nested loop can read again by its key
    bool reads_left{false};                    // a lateral item: it reads the loop's outer row
    std::vector<const bound::expr*> own;       // the predicates it took
    double read{-1};                           // the rows its scan reads before its filter, its cost; -1: its node's
    double reads() const { return read >= 0 ? read : n->rows; }
    // The order its rows come in, (rte, attno, desc), and the scan that would give it reversed.
    std::vector<std::tuple<uint16_t, uint16_t, bool>> order;
    bool* reverse{nullptr};
};

namespace
{

layout with_outer(layout l, const layout& outer)
{
    l.outer = outer.outer;
    return l;
}

// The outer row a nested loop's inner side sees: the outer side's columns, then the loop's own outer row.
layout loop_outer(const rel_plan& left, const layout& outer)
{
    layout o;
    for (const auto& [k, col] : left.l.cols)
        o.outer[{0, k.first, k.second}] = col;
    for (const auto& [k, col] : outer.outer)
        o.outer[k] = static_cast<uint16_t>(left.width + col);
    return o;
}

// The same outer row as a query one level further in sees it.
layout deeper(const layout& outer)
{
    layout o;
    for (const auto& [k, col] : outer.outer)
        o.outer[{static_cast<uint16_t>(std::get<0>(k) + 1), std::get<1>(k), std::get<2>(k)}] = col;
    return o;
}

// The outer row has range entry `rte` of this level (a loop's outer side).
// Whether a plan reads a WITH RECURSIVE's worktable, whose rows change with every round of its union.
bool reads_worktable(const node& n)
{
    if (n.kind == node_kind::worktable_scan)
        return true;
    for (const auto& c : n.children)
        if (c && reads_worktable(*c))
            return true;
    return false;
}

bool outer_has(const layout& outer, uint16_t rte)
{
    const auto it = outer.outer.lower_bound({0, rte, 0});
    return it != outer.outer.end() && std::get<0>(it->first) == 0 && std::get<1>(it->first) == rte;
}

// A program that reads input column `i`.
program column_program(uint16_t i, type_ref t)
{
    program p;
    p.regs.push_back(t);
    instruction ins;
    ins.op = opcode::column;
    ins.b = i;
    ins.type = t;
    p.code.push_back(std::move(ins));
    p.type = t;
    return p;
}

// ROW(col 0, col 1 ...) of a function's columns, named as its OUT arguments.
program record_program(const std::vector<type_ref>& cols,
                       const std::vector<std::pair<std::string_view, type_oid>>& names, type_ref t)
{
    program p;
    instruction row;
    row.op = opcode::row_build;
    for (size_t i = 0; i < cols.size(); ++i)
    {
        p.regs.push_back(cols[i]);
        instruction ins;
        ins.op = opcode::column;
        ins.a = static_cast<reg>(i);
        ins.b = static_cast<uint32_t>(i);
        ins.type = cols[i];
        p.code.push_back(std::move(ins));
        row.args.push_back(static_cast<reg>(i));
        row.names.emplace_back(names[i].first);
    }
    p.regs.push_back(t);
    row.a = static_cast<reg>(cols.size());
    row.type = t;
    p.result = row.a;
    p.code.push_back(std::move(row));
    p.type = t;
    return p;
}

}   // namespace

class planner
{
public:
    planner(const plan_options& o, plan_error& err, plan& root) : m_o(o), m_err(err), m_root(root) {}
    // While it lives, the programs compiled on this thread note the columns they read into this planner.
    struct noting
    {
        explicit noting(planner& p) : prev(std::exchange(reads_being_noted(), &p.m_reads)) {}
        ~noting() { reads_being_noted() = prev; }
        column_reads* prev;
    };
    // Each scan of the plan its columns nothing read marked, to stay NULL undecoded.
    void mark_unread(plan& p) const;
    // Only a SELECT's level has no program-less reader of a column but FOR UPDATE's keys, which it notes itself.
    bool reads_noted(const query& q) const
    {
        return q.cmd == query::command::select && !m_reads.levels.empty() && m_reads.levels.back() == &q;
    }

    // A query into a node whose output is its non-junk targets in order.
    // `extra`: conditions from the level above, already in this query's terms.
    bool plan_query(const query& q, const layout& outer, node_ptr& out, double& rows,
                    const std::vector<const bound::expr*>& extra = {});
    bool plan_query_at(const query& q, const layout& outer, node_ptr& out, double& rows,
                       const std::vector<const bound::expr*>& extra);
    bool plan_dml(const query& q, node_ptr& out);
    bool plan_dml_as(const query& q, const relation_desc& r, int leaf_rte, node_ptr& out);
    // A routed insert's leaves, each its own insert of the leaf's columns; `q` gives RETURNING and row security.
    bool route_leaves(const relation_desc& r, modify_node& m, const query* q);
    bool partition_bound(const relation_desc& r, program& out);
    bool partition_check(const relation_desc& r, target_table& t, uint8_t paths = 3);
    // An INSERT's ON CONFLICT on one leaf: the table's arbiters as the leaf's attached indexes, SET over its columns.
    bool conflict_on_leaf(const relation_desc& r, const partition_router::leaf& l, const layout& row, const query& q,
                          modify_node& lm);
    bool copy_routed(const relation_desc& r, const std::vector<uint16_t>& cols, std::unique_ptr<modify_node> m,
                     node_ptr src, node_ptr& out);
    bool target(const relation_desc& r, target_table& out) { return make_target(r, out); }
    // WITH's changes of `q`, each planned once into a subplan the statement runs before its root.
    bool plan_changes(const query& q);
    bool copy_from(const relation_desc& r, const std::vector<uint16_t>& cols, const copy_options& opts,
                   const bound::expr* where, node_ptr& out);

private:
    bool fail(std::string_view sqlstate, std::string message)
    {
        m_err.sqlstate = std::string(sqlstate);
        m_err.message = std::move(message);
        m_err.position = 0;
        return false;
    }
    // `qual`: a condition that keeps a row only where true (compiler::qual).
    bool compile(const bound::expr& e, const layout& l, program& out, bool qual = false);
    // As compile, a partitioned target's tableoid read as the oid of `leaf`, the partition the program serves.
    bool compile_leaf(const bound::expr& e, const query& q, uint32_t leaf, const layout& l, program& out);
    // json_populate_recordset's domain rules, compiled into its scan.
    bool call_domains(const bound::call& c, const layout& l, function_scan_node& f)
    {
        program scratch;
        compiler dc(scratch, l, m_o.time_zone, m_err, {});
        for (const auto& rule : c.domains)
        {
            std::shared_ptr<domain_program> d;
            if (!dc.domain_program_of(*rule, false, 0, d))
                return false;
            f.domains.push_back(std::move(d));
        }
        f.result_domain = c.domains.empty() ? 0 : c.arg_domain;
        return true;
    }
    bool constant_errors(const bound::expr& e, const layout& l);
    // A foldable expression's value: -1 an error (m_err), 1 true, 3 NULL, 0 any other value, 2 not computed here.
    int const_value(const bound::expr& x, const layout& l);
    // Whether a part of `e` that reads only constants fails to compute, which Postgres meets planning a PL/pgSQL
    // expression on its first run.
    bool folds_to_error(const bound::expr& e, const layout& l);
    // Postgres' eval_const_expressions over `x`, in place (see its definition).
    bool simplify(bound::expr_ptr& x, const layout& l);
    // Whether condition `e` can never be `truth` by its constants alone (see compile_all); `failed` on a constant's
    // error, which m_err holds.
    bool never(const bound::expr& e, bool truth, const layout& l, bool& failed);
    // The aggregates `q`'s targets and HAVING still read once simplified, as Postgres finds them after folding; some
    // point into the simplified copies, which `keep` holds.
    bool aggregates_read(const query& q, const layout& l, std::vector<bound::expr_ptr>& keep,
                         std::vector<const bound::aggregate*>& out);
    // A constant that does not compute: the plan's error (false), or Parse's to keep while the plan goes on (true).
    bool fold_failed(const db_error& err);
    bool compile_all(const std::vector<const bound::expr*>& v, const layout& l, program& out);
    compiler::sublink_fn sublinks();
    bool plan_from(const query& q, const layout& outer, rel_plan& out, const std::vector<const bound::expr*>& extra = {});
    // FROM's items joined in the order of least cost, by dynamic programming over their subsets (System R's, bushy
    // trees too): a subset's rows are its items' rows times the selectivity of the conditions within it, a split's
    // cost what join() weighs (a hash over the smaller side, a loop probing one relation by its key, a product).
    using take_fn = std::function<std::vector<const bound::expr*>(const std::set<uint16_t>&)>;
    // `p`, a conjunct of WHERE, as a semi join (EXISTS, IN) or an anti join (NOT EXISTS, NOT IN with Postgres' NULL
    // rule) of `cur` with its subquery, when the subquery is a plain SELECT whose only reads of this level are
    // equalities with its columns (they become the keys) and a hash of it costs less than the probe per row the
    // subplan would make; `done` says whether it became one.
    bool semi_join(const query& q, const bound::expr& p, rel_plan& cur, const layout& outer, bool& done);
    std::set<const bound::expr*> m_skip;   // conjuncts a semi join took as its keys, for the subquery's plan_from
    mutable bool m_qualify{false};          // deparse names every column by its relation, as a join's condition
    // The distinct values of a column in a join's condition: ANALYZE's figure, else a key's rows or a tenth of them.
    double distinct_of(const query& q, const bound::column& c) const;
    bool join_order(const query& q, std::vector<rel_plan>& items, const std::vector<const bound::expr*>& pending,
                    const layout& outer, const take_fn& take_preds, rel_plan& out);
    // The conditions on a subquery rte that go into it, copied into its terms; the others stay in `preds`.
    std::vector<const bound::expr*> push_into(const query& sub, uint16_t rte, uint16_t shift,
                                              std::vector<const bound::expr*>& preds);
    bool base(const query& q, uint16_t rte, const std::vector<const bound::expr*>& preds, const layout& outer,
              rel_plan& out);
    // A partitioned table: an Append of its leaves that its conditions on the key leave, each read with them.
    bool partitioned(const query& q, uint16_t rte, const std::vector<const bound::expr*>& preds, const layout& outer,
                     rel_plan& out);
    bool relation_access(const query& q, uint16_t rte, const std::vector<const bound::expr*>& preds,
                         const layout& outer, rel_plan& out);
    bool join(const query& q, rel_plan left, rel_plan right, range_entry::join_type t,
              const std::vector<const bound::expr*>& preds, const layout& outer, rel_plan& out);
    bool from_item(const query& q, uint16_t rte, std::vector<const bound::expr*>& pending, const layout& outer,
                   const rel_plan* left, rel_plan& out);
    bool finish(const query& q, rel_plan cur, const layout& outer, node_ptr& out, double& rows);
    // pgvector's ordered index read: a table's scan made an hnsw index's, nearest first, where ORDER BY takes it.
    bool vector_order(const query& q, rel_plan& cur, const layout& outer);
    // Postgres' ProjectSet: below, the input's columns as they are and every function's arguments; a nested loop runs
    // the functions in step for each of its rows; above, `l` finds each call as a column.
    bool project_set(const std::vector<const bound::call*>& srfs, rel_plan& cur, layout& l);
    bool limit(const query& q, const layout& outer, node_ptr& n);
    double estimate(const query& q, uint16_t rte) const;
    // A condition a scan of `rte` filters by: its share of the rows, as Postgres' clause_selectivity takes it.
    double filter_share(const bound::expr& e, uint16_t rte, const relation_desc& r, const table_stats* st) const;
    const table_stats* stats_of(const relation_desc& r) const;
    bool make_target(const relation_desc& r, target_table& out);
    // An UPDATE or DELETE of a table a publication publishes it for needs a replica identity covering the publication's
    // row filter and column list (Postgres' CheckCmdReplicaIdentity).
    bool published_identity(const relation_desc& r, node_kind k);
    // The triggers of `r` a change of kind `k` (INSERT, UPDATE, DELETE, by query `q` or COPY's) fires: its BEFORE ROW
    // bodies compiled, its AFTER ROW ones' WHEN, the statement-level ones to the plan's lists.
    bool row_triggers(const relation_desc& r, const query* q, node_kind k, modify_node& m);
    // A PL/pgSQL body's steps, a trigger's (`returns` null: RETURN NEW, OLD or NULL) or a function's.
    bool pl_steps(const std::vector<pl_stmt>& in, pl_frame& frame, const bind_context& cx,
                  const std::function<bool(const std::string&, std::optional<type_ref>, program&)>& bind,
                  std::vector<pl_step>& out, const std::string& where, const type_ref* returns = nullptr);
    // A PL/pgSQL function's call: `q` (its frame's row) below a routine node that runs the body.
    bool plan_routine(const query& q, const layout& outer, node_ptr& out, double& rows);
    const query* m_routine_frame{nullptr};                     // the call's query, planned plainly as its frame
    std::map<oid, routine_node*> m_routines;                   // the PL/pgSQL functions whose bodies are being planned
    // The LANGUAGE sql bodies being planned that call themselves: their subplan's place and what it reads outside.
    struct body_plan
    {
        uint32_t at{0};
        std::map<outer_key, type_ref> refs;
    };
    std::map<oid, body_plan> m_bodies;
    // The PL/pgSQL body being planned: CONTEXT's name of it, whether a failing step has named itself, and where an
    // expression that folds to an error is noted.
    struct pl_planning
    {
        std::string label;
        bool placed{false};
        std::string* folds{nullptr};
        // A set-returning function's row type, null for another; the value of its OUT parameters, empty for none.
        const type_ref* elem{nullptr};
        std::string out{};
        std::vector<type_ref> out_types{};
    } m_pl;
    // RETURN QUERY's step: the query's rows as an array of the set's row type, refused where their columns differ.
    bool return_query(const std::string& text, const bind_context& cx, const std::string& where, pl_step& x,
                      const std::function<bool(const std::string&, std::optional<type_ref>, program&)>& bind);
    // A step that does not plan: its line in the error's CONTEXT, its expression as the QUERY the position counts in.
    // A body's expression: one whose constant part fails is left to the run, where Postgres meets it once the
    // statement runs, and noted for the step's CONTEXT.
    bool pl_compile(const bound::expr& e, const layout& l, const std::string& text, program& out)
    {
        if (!m_pl.folds || !folds_to_error(e, l))
            return compile(e, l, out);
        if (m_pl.folds->empty())
            *m_pl.folds = text;
        return detail::compile(e, l, m_o, m_err, out, sublinks());
    }
    // `st` null: a declared variable's initial value, at the block's `line`.
    void pl_place(const pl_stmt* st, uint32_t line);
    // m_pl for one body's planning, the outer one's again after it.
    struct pl_scope
    {
        planner& p;
        pl_planning saved;
        pl_scope(planner& to, std::string label) : p(to), saved(std::exchange(to.m_pl, pl_planning{std::move(label)})) {}
        ~pl_scope() { p.m_pl = saved; }
    };
    std::shared_ptr<target_table> fk_target(const relation_desc& r);
    // The table's secondary indexes into `t`: their shapes, partial predicates and expressions.
    bool index_targets(const relation_desc& r, target_table& t);
    bool generated_targets(const relation_desc& r, target_table& t);
    // A column's DEFAULT, or its domain's when it has none.
    const std::optional<std::string>& default_of(const column_desc& c) const
    {
        static const std::optional<std::string> none;
        if (c.default_sql || !c.domain || !m_o.bind || !m_o.bind->catalog)
            return c.default_sql;
        const domain_desc* d = m_o.bind->catalog->domain(c.domain);
        return d && d->base.oid == c.type.oid ? d->default_sql : none;
    }
    // The NOT NULL and CHECKs of the domains of `r`'s columns, held by `t` over its row.
    bool domain_targets(const relation_desc& r, target_table& t);
    bool bind_text(const std::string& sql, const relation_desc& r, std::optional<type_ref> want, bound::expr_ptr& out);
    std::string deparse(const bound::expr& e, const query& q) const;
    // A sort key as EXPLAIN shows it: an expression the node below computed in parentheses, as a column of it.
    std::string sort_key_text(const bound::expr& e, const query& q) const
    {
        return e.k == bound::kind::column ? deparse(e, q) : "(" + deparse(e, q) + ")";
    }
    void filter_detail(node& n, const char* what, const std::vector<const bound::expr*>& v, const query& q) const;

    void add_columns(rel_plan& p, uint16_t rte, const std::vector<type_ref>& types)
    {
        for (uint16_t a = 1; a <= types.size(); ++a)
            p.l.cols[{rte, a}] = static_cast<uint16_t>(p.width + a - 1);
        p.width = static_cast<uint16_t>(p.width + types.size());
        p.rtes.insert(rte);
    }

    const plan_options& m_o;
    plan_error& m_err;
    plan& m_root;
    std::map<std::pair<const query*, int>, uint32_t> m_ctes;   // a materialized CTE's subplan
    const query* m_dml{nullptr};                               // the INSERT whose DEFAULTs VALUES fills
    std::vector<bound::expr_ptr> m_defaults;                   // its columns' defaults, per table column
    std::map<oid, std::shared_ptr<target_table>> m_fk_targets;   // the foreign key actions' tables, once each
    // MySQL's foreign_key_checks = 0: no foreign key is checked and none acts.
    bool fk_off() const { return m_o.bind && !m_o.bind->fk_checks; }
    std::vector<bound::expr_ptr> m_kept;                       // an earlier INSERT's defaults, alive with its plan
    int m_rowid_rte{-1};                                       // the change's target without a primary key
    int m_values_named{0};                                     // the multi-row VALUES named "*VALUES*" so far
    // UPDATE or DELETE of a partitioned table, planned leaf by leaf: the target and the one leaf read now, and
    // whether its conditions pruned it.
    int m_leaf_rte{-1}, m_leaf{-1};
    bool m_leaf_pruned{false};
    std::vector<oid> m_leaf_oids;   // UPDATE of a partitioned table: every leaf a row may move to
    // A partition read for its table, named as EXPLAIN names it: the table's alias, numbered when several are read.
    std::map<std::pair<const query*, uint16_t>, std::string> m_shown;
    const std::string& shown_alias(const query& q, uint16_t rte) const
    {
        const auto it = m_shown.find({&q, rte});
        return it != m_shown.end() ? it->second : q.rtable[rte].alias;
    }
    bool plan_routed_insert(const query& q, node_ptr& out);
    bool plan_leaf_changes(const query& q, node_ptr& out);
    column_reads m_reads;
    // A scan of a SELECT: its query level and range entry, the key of its columns' reads.
    std::map<const node*, std::pair<const void*, uint16_t>> m_scan_levels;
    // An index scan's entry: the table's attno of each of its columns, 0 for an expression or the row id; the first
    // `second` are the index's own, the rest the primary key's.
    std::map<const node*, std::pair<std::vector<int16_t>, size_t>> m_entry_attnos;
    // A new scan at the address of one a discarded plan freed starts with none of that one's notes.
    void forget(const node* n)
    {
        m_scan_levels.erase(n);
        m_entry_attnos.erase(n);
        m_join_cols.erase(n);
    }
    // A join of a SELECT: its query level and per given column the range entry and column it carries (none: computed).
    std::map<const node*, std::pair<const void*, std::vector<std::pair<uint16_t, uint16_t>>>> m_join_cols;
    void note_join(const query& q, const node* n, const layout& l, size_t width)
    {
        if (!reads_noted(q))
        {
            m_join_cols.erase(n);
            return;
        }
        std::vector<std::pair<uint16_t, uint16_t>> cols(width, {UINT16_MAX, 0});
        for (const auto& [k, i] : l.cols)
            if (i < width)
                cols[i] = k;
        for (const auto& [x, i] : l.computed)
            if (i < width)
                cols[i] = {UINT16_MAX, 0};
        m_join_cols[n] = {&q, std::move(cols)};
    }
    std::vector<bound::expr_ptr> m_owned;                      // conditions copied into subqueries
    // Each x IS [NOT] DISTINCT FROM NULL of `v` as x IS [NOT] NULL, as Postgres 19 plans it; not a row's, whose IS
    // NULL means more.
    void null_tests(std::vector<const bound::expr*>& v);
    std::map<std::string, uint32_t> m_worktables;              // the WITH RECURSIVE being planned, by its name
    uint32_t m_next_worktable{0};
};

namespace
{

// What reads only constants, immutable functions and casts Postgres would fold.
bool foldable(const bound::expr& e)
{
    using K = bound::kind;
    const auto all = [](const auto& v) {
        for (const auto& x : v)
            if (x && !foldable(*x))
                return false;
        return true;
    };
    const auto timely = [](type_oid t) {
        const type_info* i = type_of(t);
        return i && (i->cat == category::datetime || i->cat == category::timespan);
    };
    const auto immutable = [](const func_info* f) {
        return !f || (f->vol == volatility::immutable && !f->agg && !f->window && !f->set_returning);
    };
    switch (e.k)
    {
    case K::constant: return true;
    case K::call:
    {
        const auto& c = static_cast<const bound::call&>(e);
        return c.func && immutable(c.func) && all(c.args);
    }
    case K::cast:
    {
        const auto& c = static_cast<const bound::cast&>(e);
        return c.arg && !timely(c.type.oid) && !timely(c.arg->type.oid) && foldable(*c.arg);
    }
    case K::and_: case K::or_: case K::not_: case K::coalesce: case K::nullif: case K::greatest: case K::least:
    case K::array: case K::row:
        return all(static_cast<const bound::list&>(e).args);
    case K::case_:
    {
        const auto& c = static_cast<const bound::case_&>(e);
        for (const auto& [w, r] : c.whens)
            if (!foldable(*w) || !foldable(*r))
                return false;
        return !c.otherwise || foldable(*c.otherwise);
    }
    case K::null_test: case K::bool_test: case K::distinct:
    {
        const auto& t = static_cast<const bound::test&>(e);
        return immutable(t.cmp) && foldable(*t.arg) && (!t.other || foldable(*t.other));
    }
    case K::in_list: case K::any_all:
    {
        const auto& q = static_cast<const bound::quantified&>(e);
        return immutable(q.cmp) && foldable(*q.left) && all(q.items) && (!q.array || foldable(*q.array));
    }
    case K::subscript:
    {
        const auto& s = static_cast<const bound::subscript&>(e);
        for (const auto& [lo, hi] : s.ranges)
            if ((lo && !foldable(*lo)) || (hi && !foldable(*hi)))
                return false;
        return foldable(*s.base);
    }
    case K::field: return foldable(*static_cast<const bound::field&>(e).base);
    default: return false;
    }
}

}   // namespace

int planner::const_value(const bound::expr& x, const layout& l)
{
    if (!foldable(x))
        return 2;
    program p;
    if (!detail::compile(x, l, m_o, m_err, p, sublinks()))
        return -1;
    db_error err;
    // A program of one step is its constant already, which fold_constant leaves as it is.
    if (p.code.size() >= 2 && !fold_constant(p, m_o.time_zone, &err))
        return !err.sqlstate.empty() && !fold_failed(err) ? -1 : 2;
    if (p.constants.empty())
        return 2;
    const auto& c = p.constants.front();
    return c.second ? 3 : x.type.oid == types::bool_ && c.first.b ? 1 : 0;
}

bool planner::folds_to_error(const bound::expr& e, const layout& l)
{
    if (e.k == bound::kind::constant || e.k == bound::kind::column || e.k == bound::kind::param)
        return false;
    if (foldable(e))
    {
        // Computed here for its error alone, past fold_failed, which would make it the calling statement's.
        program p;
        plan_error pe;
        db_error err;
        return detail::compile(e, l, m_o, pe, p, sublinks()) && p.code.size() >= 2 &&
               !fold_constant(p, m_o.time_zone, &err) && !err.sqlstate.empty();
    }
    bool bad = false;
    detail::each_child(e, [&](const bound::expr& x) { bad = bad || folds_to_error(x, l); });
    return bad;
}

// Postgres folds what reads only constants while it plans (eval_const_expressions), so an error there is the
// statement's before its first row, or Bind's: each foldable part is computed once here for its error alone. A
// constant before it decides, as there, whether a CASE arm, a COALESCE argument or an AND/OR operand is reached.
bool planner::constant_errors(const bound::expr& e, const layout& l)
{
    using K = bound::kind;
    const auto value = [&](const bound::expr& x) { return const_value(x, l); };
    const auto walk = [&](const bound::expr* x) { return !x || constant_errors(*x, l); };
    if (e.k == K::constant || e.k == K::column || e.k == K::param)
        return true;
    if (foldable(e))
        return value(e) != -1;
    switch (e.k)
    {
    case K::case_:
    {
        const auto& c = static_cast<const bound::case_&>(e);
        for (const auto& [w, r] : c.whens)
        {
            const int v = value(*w);
            if (v == -1)
                return false;
            if (v == 0 || v == 3)
                continue;
            if ((v == 2 && !walk(w.get())) || !walk(r.get()))
                return false;
            if (v == 1)
                return true;
        }
        return walk(c.otherwise.get());
    }
    case K::coalesce: case K::and_: case K::or_:
        for (const auto& a : static_cast<const bound::list&>(e).args)
        {
            const int v = value(*a);
            if (v == -1)
                return false;
            if (v == 2)
            {
                if (!walk(a.get()))
                    return false;
                continue;
            }
            // COALESCE stops at a constant that is not NULL, AND at false, OR at true.
            if (e.k == K::coalesce ? v != 3 : e.k == K::and_ ? v == 0 : v == 1)
                return true;
        }
        return true;
    case K::call:
        for (const auto& a : static_cast<const bound::call&>(e).args)
            if (!walk(a.get()))
                return false;
        return true;
    case K::cast: return walk(static_cast<const bound::cast&>(e).arg.get());
    case K::not_: case K::nullif: case K::greatest: case K::least: case K::array: case K::row:
        for (const auto& a : static_cast<const bound::list&>(e).args)
            if (!walk(a.get()))
                return false;
        return true;
    case K::null_test: case K::bool_test: case K::distinct:
    {
        const auto& t = static_cast<const bound::test&>(e);
        return walk(t.arg.get()) && walk(t.other.get());
    }
    case K::in_list: case K::any_all:
    {
        const auto& q = static_cast<const bound::quantified&>(e);
        if (!walk(q.left.get()) || !walk(q.array.get()))
            return false;
        for (const auto& i : q.items)
            if (!walk(i.get()))
                return false;
        return true;
    }
    case K::sublink: return walk(static_cast<const bound::sublink&>(e).test.get());
    case K::subscript:
    {
        const auto& s = static_cast<const bound::subscript&>(e);
        if (!walk(s.base.get()))
            return false;
        for (const auto& [lo, hi] : s.ranges)
            if (!walk(lo.get()) || !walk(hi.get()))
                return false;
        return true;
    }
    case K::field: return walk(static_cast<const bound::field&>(e).base.get());
    default: return true;
    }
}

namespace
{

// Whether simplify() can change `e`: a COALESCE or a CASE in it, and no sublink, whose query is not copied.
bool decided_by_constants(const bound::expr& e)
{
    bool found = e.k == bound::kind::coalesce || e.k == bound::kind::case_, sub = e.k == bound::kind::sublink;
    if (!sub)
        detail::each_child(e, [&](const bound::expr& x) {
            if (decided_by_constants(x))
                found = true;
            else if (x.k == bound::kind::sublink)
                sub = true;
        });
    return found && !sub;
}

bound::expr_ptr constant_of(type_ref t, ast::loc_t loc, const char* text)
{
    auto c = std::make_unique<bound::constant>();
    c->type = t;
    c->loc = loc;
    c->null = text == nullptr;
    if (text)
        c->text = text;
    return c;
}

bool same_type(const bound::expr& a, const bound::expr& b)
{
    return a.type.oid == b.type.oid && a.type.typmod == b.type.typmod;
}

}   // namespace

// Postgres' eval_const_expressions on what is not one constant, from the bottom up: a part that became constant is
// computed (its error the statement's), a strict call over a NULL constant is NULL, COALESCE ends at its first
// constant that is not NULL, a CASE arm whose condition is a constant false or NULL is dropped unread and one that is
// true ends it, AND and OR drop the constants that do not decide them and end at one that does.
bool planner::simplify(bound::expr_ptr& x, const layout& l)
{
    using K = bound::kind;
    if (!x || x->k == K::constant || x->k == K::column || x->k == K::param || x->k == K::sublink)
        return true;
    // What a node below computed (a group key, an aggregate) stays as it is, so it is still found.
    for (const auto& [c, col] : l.computed)
        if (same(*c, *x))
            return true;
    if (foldable(*x))
        return const_value(*x, l) != -1;
    const auto each = [&](std::vector<bound::expr_ptr>& v) {
        for (auto& a : v)
            if (!simplify(a, l))
                return false;
        return true;
    };
    switch (x->k)
    {
    case K::call:
    {
        auto& c = static_cast<bound::call&>(*x);
        if (!each(c.args))
            return false;
        if (c.func && c.func->strict && !c.func->set_returning && c.domains.empty() &&
            std::any_of(c.args.begin(), c.args.end(), [&](const bound::expr_ptr& a) { return a && const_value(*a, l) == 3; }))
            x = constant_of(x->type, x->loc, nullptr);
        else if (foldable(*x) && const_value(*x, l) == -1)
            return false;
        return true;
    }
    case K::cast:
    {
        auto& c = static_cast<bound::cast&>(*x);
        if (!simplify(c.arg, l))
            return false;
        return !foldable(*x) || const_value(*x, l) != -1;
    }
    case K::and_: case K::or_:
    {
        auto& li = static_cast<bound::list&>(*x);
        const bool conj = x->k == K::and_;
        std::vector<bound::expr_ptr> kept;
        bool null = false;
        for (auto& a : li.args)
        {
            if (!simplify(a, l))
                return false;
            const int v = const_value(*a, l);
            if (v == -1)
                return false;
            if (v == 3)
            {
                if (!std::exchange(null, true))
                    kept.push_back(constant_of(x->type, a->loc, nullptr));
                continue;
            }
            if (v == 0 || v == 1)
            {
                // false ends an AND, true an OR; the other drops out.
                if ((v == 1) != conj)
                {
                    x = constant_of(x->type, x->loc, conj ? "false" : "true");
                    return true;
                }
                continue;
            }
            kept.push_back(std::move(a));
        }
        if (kept.empty())
            x = constant_of(x->type, x->loc, conj ? "true" : "false");
        else if (kept.size() == 1)
            x = std::move(kept[0]);
        else
            li.args = std::move(kept);
        return true;
    }
    case K::coalesce:
    {
        auto& li = static_cast<bound::list&>(*x);
        std::vector<bound::expr_ptr> kept;
        for (auto& a : li.args)
        {
            if (!simplify(a, l))
                return false;
            const int v = const_value(*a, l);
            if (v == -1)
                return false;
            if (v == 3)
                continue;
            const bool last = v == 0 || v == 1;
            kept.push_back(std::move(a));
            if (last)
                break;
        }
        if (kept.empty())
            x = constant_of(x->type, x->loc, nullptr);
        else if (kept.size() == 1 && same_type(*kept[0], *x))
            x = std::move(kept[0]);
        else
            li.args = std::move(kept);
        return true;
    }
    case K::case_:
    {
        auto& c = static_cast<bound::case_&>(*x);
        std::vector<std::pair<bound::expr_ptr, bound::expr_ptr>> kept;
        bool ended = false;
        for (auto& [w, r] : c.whens)
        {
            if (!simplify(w, l))
                return false;
            const int v = const_value(*w, l);
            if (v == -1)
                return false;
            if (v == 0 || v == 3)
                continue;
            if (!simplify(r, l))
                return false;
            if (v == 1)
            {
                c.otherwise = std::move(r);
                ended = true;
                break;
            }
            kept.emplace_back(std::move(w), std::move(r));
        }
        if (!ended && !simplify(c.otherwise, l))
            return false;
        c.whens = std::move(kept);
        if (c.whens.empty() && !c.otherwise)
            x = constant_of(x->type, x->loc, nullptr);
        else if (c.whens.empty() && same_type(*c.otherwise, *x))
            x = std::move(c.otherwise);
        return true;
    }
    case K::not_: case K::nullif: case K::greatest: case K::least: case K::array: case K::row:
        return each(static_cast<bound::list&>(*x).args);
    case K::null_test: case K::bool_test: case K::distinct:
    {
        auto& t = static_cast<bound::test&>(*x);
        if (!simplify(t.arg, l) || !simplify(t.other, l))
            return false;
        return true;
    }
    case K::in_list: case K::any_all:
    {
        auto& q = static_cast<bound::quantified&>(*x);
        return simplify(q.left, l) && each(q.items) && simplify(q.array, l);
    }
    default: return true;
    }
}

bool planner::aggregates_read(const query& q, const layout& l, std::vector<bound::expr_ptr>& keep,
                              std::vector<const bound::aggregate*>& out)
{
    bool sublink = false;
    std::function<void(const bound::expr&)> find = [&](const bound::expr& e) {
        if (e.k == bound::kind::aggregate)
        {
            out.push_back(static_cast<const bound::aggregate*>(&e));
            return;
        }
        sublink = sublink || e.k == bound::kind::sublink;
        detail::each_child(e, find);
    };
    const auto one = [&](const bound::expr* e) {
        if (!e)
            return true;
        if (!foldable(*e) && decided_by_constants(*e))
            if (bound::expr_ptr s = clone_shifted(*e, 0, true))
            {
                if (!simplify(s, l))
                    return false;
                find(*s);
                keep.push_back(std::move(s));
                return true;
            }
        find(*e);
        return true;
    };
    for (const target_entry& t : q.targets)
        if (!one(t.e.get()))
            return false;
    if (!one(q.having.get()))
        return false;
    // A subquery may read this level's aggregates inside, where no walk here reaches: all of them stay.
    if (sublink)
        out.assign(q.aggregates.begin(), q.aggregates.end());
    return true;
}

bool planner::compile(const bound::expr& e, const layout& l, program& out, bool qual)
{
    bound::expr_ptr simplified;
    if (!foldable(e) && decided_by_constants(e))
    {
        simplified = clone_shifted(e, 0, true);
        if (!simplify(simplified, l))
            return false;
    }
    const bound::expr& x = simplified ? *simplified : e;
    const bool whole = foldable(x);
    if (!whole && !constant_errors(x, l))
        return false;
    if (!detail::compile(x, l, m_o, m_err, out, sublinks(), qual))
        return false;
    // Constant folding: what reads nothing but constants and immutable functions is computed once, here.
    db_error err;
    if (!fold_constant(out, m_o.time_zone, &err) && whole && !err.sqlstate.empty())
        return fold_failed(err);
    return true;
}

bool planner::compile_leaf(const bound::expr& e, const query& q, uint32_t leaf, const layout& l, program& out)
{
    const range_entry& t = q.rtable[q.result_rte];
    if (!t.tableoid_attno || !reads_column(e, q.result_rte, t.tableoid_attno))
        return compile(e, l, out);
    bound::expr_ptr x = with_leaf_oid(e, t, q.result_rte, leaf);
    if (!x)
        return fail("0A000", "tableoid of a partitioned table beside a volatile call or a sub-select is not supported yet");
    return compile(*x, l, out);
}

bool planner::fold_failed(const db_error& err)
{
    plan_error& to = m_o.fold_error ? *m_o.fold_error : m_err;
    // Parse's plan keeps the first one, as the run would meet it first.
    if (to.sqlstate.empty())
    {
        to.sqlstate = err.sqlstate;
        to.message = err.message;
        to.detail = err.detail;
        to.hint = err.hint;
        to.context = err.context;
        to.position = 0;
    }
    return m_o.fold_error != nullptr;
}

bool planner::never(const bound::expr& e, bool truth, const layout& l, bool& failed)
{
    using K = bound::kind;
    // -1 an error, 1 true, 3 NULL, 0 another constant value, 2 not a constant; a strict call over a NULL is NULL.
    std::function<int(const bound::expr&)> state = [&](const bound::expr& x) -> int {
        if (x.k == K::constant && (static_cast<const bound::constant&>(x).null || x.type.oid != types::bool_))
            return static_cast<const bound::constant&>(x).null ? 3 : 0;
        if (foldable(x))
        {
            const int v = const_value(x, l);
            failed = failed || v == -1;
            return v;
        }
        if (x.k == K::call)
        {
            const auto& c = static_cast<const bound::call&>(x);
            if (c.func && c.func->strict && !c.func->set_returning && c.domains.empty())
                for (const auto& a : c.args)
                    if (a && state(*a) == 3)
                        return 3;
        }
        return 2;
    };
    const int v = state(e);
    if (v == 3 || v == (truth ? 0 : 1))
        return true;
    if (e.k != K::not_ && e.k != K::and_ && e.k != K::or_)
        return false;
    const auto& args = static_cast<const bound::list&>(e).args;
    if (e.k == K::not_)
        return never(*args[0], !truth, l, failed);
    // The connective that one such operand decides, or that needs all of them as constants.
    if ((e.k == K::and_) == truth)
        return std::any_of(args.begin(), args.end(), [&](const bound::expr_ptr& a) { return never(*a, truth, l, failed); });
    return std::all_of(args.begin(), args.end(), [&](const bound::expr_ptr& a) {
        const int w = state(*a);
        return w == 3 || w == (truth ? 0 : 1);
    });
}

namespace
{

// What Postgres' cost_qual_eval charges a condition, in operator calls: each function, operator or cast function
// one, an IN list half a comparison per item, a subquery far more; AND, OR, NOT, CASE and tests nothing of their own.
double qual_cost(const bound::expr& e)
{
    using K = bound::kind;
    double c = 0;
    switch (e.k)
    {
    case K::call: c = 1; break;
    case K::cast: c = static_cast<const bound::cast&>(e).how ? 1 : 0; break;
    case K::in_list: case K::any_all:
    {
        const auto& q = static_cast<const bound::quantified&>(e);
        c = 0.5 * static_cast<double>(std::max<size_t>(q.items.size(), q.array ? 100 : 1));
        break;
    }
    case K::sublink: return 1e6;
    default: break;
    }
    detail::each_child(e, [&](const bound::expr& x) { c += qual_cost(x); });
    return c;
}

}   // namespace

bool planner::compile_all(const std::vector<const bound::expr*>& given, const layout& l, program& out)
{
    // A condition that can never be true by its constants alone ends the list unread, as Postgres makes it a One-Time
    // Filter: a NULL or false conjunct, an OR of them, NOT of what is never false, with NOT moved in as negate_clause.
    bool failed = false;
    for (const bound::expr* e : given)
        if (never(*e, true, l, failed))
        {
            // Postgres folds the conjuncts in their order first, to the first constant false.
            for (const bound::expr* c : given)
            {
                if (!constant_errors(*c, l))
                    return false;
                if (foldable(*c) && const_value(*c, l) == 0)
                    break;
            }
            if (failed)
                return false;
            bound::constant no;
            no.type = {types::bool_, -1};
            no.text = "false";
            return compile(no, l, out);
        }
    if (failed)
        return false;
    // The cheapest first, as order_qual_clauses sorts them; equal ones keep their order.
    std::vector<const bound::expr*> v = given;
    if (v.size() > 1)
    {
        std::vector<std::pair<double, const bound::expr*>> by;
        for (const bound::expr* e : v)
            by.emplace_back(qual_cost(*e), e);
        std::stable_sort(by.begin(), by.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        for (size_t k = 0; k < v.size(); ++k)
            v[k] = by[k].second;
    }
    if (v.size() == 1)
        return compile(*v[0], l, out, true);
    // The conjuncts are borrowed into one AND for the compiler and given back after it.
    bound::list all(bound::kind::and_);
    all.type = {types::bool_, -1};
    for (const bound::expr* e : v)
        all.args.emplace_back(const_cast<bound::expr*>(e));
    const bool ok = compile(all, l, out, true);
    for (auto& a : all.args)
    {
        bound::expr* given_back = a.release();
        (void)given_back;
    }
    return ok;
}

compiler::sublink_fn planner::sublinks()
{
    // A sublink is a subplan of the root; what it reads of the levels around it the calling program hands over as
    // arguments, which the subplan reads as its outer row.
    return [this](const bound::sublink& s, compiler& c, reg& out) {
        std::map<outer_key, type_ref> refs;
        // A function's call of itself hands its frame to the subplan of the body around it, already placed.
        const auto body = s.again ? m_bodies.find(s.again) : m_bodies.end();
        if (s.again && body == m_bodies.end())
            return fail("XX000", "a function's call of itself outside its body");
        if (s.again)
            refs = body->second.refs;
        else
            outer_refs(*s.sub, 1, refs);
        layout inner;
        std::vector<reg> args;
        for (const auto& [k, t] : refs)
        {
            bound::column col;
            col.levels_up = std::get<0>(k);
            col.rte = std::get<1>(k);
            col.attno = std::get<2>(k);
            col.type = t;
            reg r;
            if (!c.expr(col, r))
                return false;
            args.push_back(r);
            inner.outer[{static_cast<uint16_t>(std::get<0>(k) + 1), std::get<1>(k), std::get<2>(k)}] =
                static_cast<uint16_t>(args.size() - 1);
        }
        reg test{0};
        if (s.test && !c.expr(*s.test, test))
            return false;
        uint32_t at = 0;
        if (s.again)
            at = body->second.at;
        else
        {
            // A body that calls itself has its place before it is planned, which its calls run.
            std::optional<body_plan> was;
            if (s.body_of)
            {
                if (const auto it = m_bodies.find(s.body_of); it != m_bodies.end())
                    was = it->second;
                m_bodies[s.body_of] = {static_cast<uint32_t>(m_root.subplans.size()), refs};
                m_root.subplans.emplace_back();
            }
            node_ptr sub;
            double rows = 0;
            const bool planned = plan_query(*s.sub, inner, sub, rows);
            if (s.body_of)
            {
                at = m_bodies[s.body_of].at;
                if (was)
                    m_bodies[s.body_of] = *was;
                else
                    m_bodies.erase(s.body_of);
            }
            if (!planned)
                return false;
            if (s.body_of)
                m_root.subplans[at] = std::move(sub);
            else
            {
                m_root.subplans.push_back(std::move(sub));
                at = static_cast<uint32_t>(m_root.subplans.size() - 1);
            }
        }
        instruction i;
        switch (s.t)
        {
        case bound::sublink::form::exists: i.op = opcode::subplan_exists; break;
        case bound::sublink::form::scalar: i.op = opcode::subplan_scalar; break;
        case bound::sublink::form::array: i.op = opcode::subplan_array; break;
        case bound::sublink::form::any:
        case bound::sublink::form::all: i.op = opcode::subplan_any; break;
        }
        i.b = at;
        i.args = std::move(args);
        if (s.test)
        {
            i.c = test;
            i.func = intern(s.cmp, {types::bool_, -1});
            i.d = s.t == bound::sublink::form::all ? 1 : 0;
        }
        if (s.rerun)
        {
            i.d |= 2;
            c.prog().volatile_ = true;
        }
        using frame = bound::sublink::frame;
        const uint32_t level = s.level == frame::query      ? pg_depth::query
                               : s.level == frame::sql_call ? pg_depth::sql_call
                               : s.level == frame::pl_call  ? pg_depth::pl_call
                                                            : 0;
        i.d |= (level + (s.in_from ? pg_depth::in_from : 0)) << 8;
        i.type = s.type;
        i.a = c.new_reg(s.type);
        out = c.emit(std::move(i));
        return true;
    };
}

const table_stats* planner::stats_of(const relation_desc& r) const
{
    if (m_o.stats)
        if (const table_stats* s = m_o.stats->stats(r.id); s && s->rows >= 0)
            return s;
    if (m_o.bind && m_o.bind->catalog)
        if (const table_stats* s = m_o.bind->catalog->statistics(r.id); s && s->rows >= 0)
            return s;
    return nullptr;
}

double planner::estimate(const query& q, uint16_t rte) const
{
    const range_entry& e = q.rtable[rte];
    if (e.t == range_entry::type::relation && e.rel)
    {
        if (const table_stats* s = stats_of(*e.rel))
            return std::max(1.0, s->rows);
        if (e.rel->rows >= 0)
            return std::max(1.0, e.rel->rows);
    }
    if (e.t == range_entry::type::values)
        return std::max<double>(1, static_cast<double>(e.values.size()));
    return default_rows;
}

// Whether `e` reads nothing of range entry `rte` and no sublink.
bool free_of(const bound::expr& e, uint16_t rte)
{
    std::set<uint16_t> used;
    bool opaque = false;
    rtes_of(e, used, opaque);
    return !opaque && !used.count(rte);
}

// A column of `rte` that is one of several keys: `col IN (...)`, `col = ANY (array)`, or an OR whose every arm is
// equalities on the same columns (what `(a, b) IN ((..), ..)` binds to), as Postgres' ScalarArrayOpExpr scans them.
struct list_pred
{
    size_t pred{0};
    std::vector<uint16_t> attnos;                       // the columns, in the predicate's order
    std::vector<std::vector<const bound::expr*>> rows;  // per item its value for each column
    const bound::expr* array{nullptr};                  // = ANY (array)
};

bool as_list_pred(const bound::expr& e, uint16_t rte, list_pred& out)
{
    const auto bare = [&](const bound::expr& y) -> const bound::column* {
        const bound::expr& x = under_relabel(y);
        if (x.k != bound::kind::column)
            return nullptr;
        const auto& c = static_cast<const bound::column&>(x);
        return c.levels_up == 0 && c.rte == rte ? &c : nullptr;
    };
    if (e.k == bound::kind::in_list || e.k == bound::kind::any_all)
    {
        const auto& q = static_cast<const bound::quantified&>(e);
        const bound::column* c = q.left ? bare(*q.left) : nullptr;
        if (q.all || q.op != "=" || !c)
            return false;
        out.attnos = {c->attno};
        if (q.array)
        {
            const type_info* at = type_of(q.array->type.oid);
            if (!at || !key_compatible(at->element, c->type.oid) || !free_of(*q.array, rte))
                return false;
            out.array = q.array.get();
            return true;
        }
        for (const auto& x : q.items)
        {
            if (!key_compatible(x->type.oid, c->type.oid) || !free_of(*x, rte))
                return false;
            out.rows.push_back({x.get()});
        }
        return !out.rows.empty();
    }
    if (e.k != bound::kind::or_)
        return false;
    for (const auto& arm : static_cast<const bound::list&>(e).args)
    {
        std::vector<const bound::expr*> cs;
        conjuncts(arm.get(), cs);
        std::vector<const bound::expr*> row(out.attnos.size(), nullptr);
        for (const bound::expr* c : cs)
        {
            key_pred kp;
            if (!as_key_pred(*c, rte, kp) || kp.op != "=" || kp.explicit_coll)
                return false;
            if (out.rows.empty() && std::find(out.attnos.begin(), out.attnos.end(), kp.attno) == out.attnos.end())
            {
                out.attnos.push_back(kp.attno);
                row.push_back(nullptr);
            }
            const auto at = std::find(out.attnos.begin(), out.attnos.end(), kp.attno);
            if (at == out.attnos.end() || row[static_cast<size_t>(at - out.attnos.begin())])
                return false;
            row[static_cast<size_t>(at - out.attnos.begin())] = kp.value;
        }
        if (row.empty() || std::find(row.begin(), row.end(), nullptr) != row.end())
            return false;
        out.rows.push_back(std::move(row));
    }
    return !out.rows.empty();
}

bool planner::relation_access(const query& q, uint16_t rte, const std::vector<const bound::expr*>& preds,
                              const layout& outer, rel_plan& out)
{
    const range_entry& e = q.rtable[rte];
    const relation_desc& r = *e.rel;
    const double total = estimate(q, rte);
    const table_stats* st = stats_of(r);
    // A partition on another shard is read whole there, its conditions checked here.
    const bool remote = r.place > 0;
    // A key's value may read only what the scan has when it opens: parameters and the outer row.
    const auto at_open = [&](const bound::expr& v) {
        std::set<uint16_t> used;
        bool opaque = false;
        rtes_of(v, used, opaque);
        return std::all_of(used.begin(), used.end(), [&](uint16_t u) { return outer_has(outer, u); });
    };
    // The tree indexes a read may take, each expression part's bound once (shared by equal ones) and named by a
    // column number past the table's.
    const auto tree_index = [&](const index_desc& x) {
        return !x.primary && x.valid && !x.where_sql && !gist::keyed_items(x.method) && !vector_method(x) && !keyed_otherwise(r, x, m_o.bind);
    };
    const auto first_expr = static_cast<uint16_t>(r.columns.size() + 1);
    std::vector<bound::expr_ptr> key_exprs;
    std::map<const index_desc*, std::vector<int16_t>> expr_keys;
    if (m_o.enable_indexscan && !remote)
        for (const index_desc& x : r.indexes)
            if (tree_index(x) && expression_index(x))
            {
                std::vector<int16_t> key = x.columns;
                for (size_t k = 0; k < key.size() && !key.empty(); ++k)
                {
                    if (key[k] != 0)
                        continue;
                    bound::expr_ptr b;
                    if (k >= x.exprs.size() || !bind_text(x.exprs[k], r, std::nullopt, b))
                    {
                        key.clear();
                        break;
                    }
                    move_to_rte(*b, rte);
                    size_t j = 0;
                    while (j < key_exprs.size() && !same(*key_exprs[j], *b))
                        ++j;
                    if (j == key_exprs.size())
                        key_exprs.push_back(std::move(b));
                    key[k] = static_cast<int16_t>(first_expr + j);
                }
                if (!key.empty())
                    expr_keys.emplace(&x, std::move(key));
            }
    // A column's type, or an index expression's.
    const auto key_type = [&](uint16_t a) {
        return a < first_expr ? r.columns[a - 1u].type : key_exprs[a - first_expr]->type;
    };
    std::vector<key_pred> kp;
    std::vector<list_pred> lp;
    // A pattern's range bounds (their constants and, for EXPLAIN, their conditions); the pattern stays the filter.
    std::vector<bound::expr_ptr> derived;
    std::vector<const bound::expr*> derived_conds;
    std::vector<const bound::expr*> derived_from;   // per derived condition, the pattern it bounds
    for (size_t i = 0; i < preds.size(); ++i)
    {
        key_pred p;
        if (remote)
            continue;
        if (as_key_pred(*preds[i], rte, p, key_exprs, first_expr))
        {
            if (!at_open(*p.value))
                continue;
            if (p.explicit_coll && !same_collation(p.coll, p.attno < first_expr
                                                               ? r.columns[p.attno - 1u].type.coll
                                                               : implicit_collation(*key_exprs[p.attno - first_expr])))
                continue;
            p.pred = i;
            kp.push_back(p);
            continue;
        }
        prefix_pred pp;
        if (as_prefix_pred(*preds[i], rte, pp))
        {
            // [prefix, prefix with its last byte one up): the bytes past a last ASCII one dropped, so the bound
            // stays UTF-8 (a looser bound, as the pattern stays the filter); none past a prefix of no ASCII.
            std::string up = pp.weighed ? std::move(pp.upper) : pp.prefix;
            while (!pp.weighed && !up.empty() && static_cast<uint8_t>(up.back()) >= 0x7f)
                up.pop_back();
            if (!pp.weighed && !up.empty())
                ++up.back();
            const auto add_bound = [&](const char* op, std::string v) {
                auto k = std::make_unique<bound::constant>();
                k->type = pp.type;
                k->text = v;
                auto shown = std::make_unique<bound::constant>();
                shown->type = {types::text, -1};
                shown->text = std::move(v);
                auto cond = std::make_unique<bound::call>();
                cond->op = op;
                cond->type = {types::bool_, -1};
                cond->args.push_back(substitute(*pp.col, -1, nullptr, 0));
                cond->args.push_back(std::move(shown));
                key_pred d;
                d.pred = preds.size() + derived_conds.size();
                d.attno = pp.attno;
                d.op = op;
                d.value = k.get();
                kp.push_back(d);
                derived_conds.push_back(cond.get());
                derived_from.push_back(preds[i]);
                derived.push_back(std::move(k));
                derived.push_back(std::move(cond));
            };
            add_bound(">=", pp.prefix);
            if (!up.empty())
                add_bound("<", std::move(up));
            continue;
        }
        list_pred l;
        if (remote || !as_list_pred(*preds[i], rte, l))
            continue;
        bool ok = !l.array || at_open(*l.array);
        for (const auto& row : l.rows)
            for (const bound::expr* v : row)
                ok = ok && at_open(*v);
        if (!ok)
            continue;
        l.pred = i;
        lp.push_back(std::move(l));
    }
    // A list's keys; a parameter's array is taken as ten, as Postgres' estimate_array_length does.
    const auto keys_of = [](const list_pred& l) { return l.array ? 10.0 : static_cast<double>(l.rows.size()); };
    // One column of the key's equality prefix: a single value, or a column of a list's tuples.
    struct part
    {
        const key_pred* eq{nullptr};
        const list_pred* list{nullptr};
        uint16_t of{0};                   // the list's column it is
    };
    // Every key the table can be read by: its own (the primary key, or the hidden row id) and each index.
    struct path
    {
        const index_desc* idx{nullptr};   // null: the table's own tree
        std::vector<int16_t> key;
        std::vector<bool> desc;
        double rows{0};
        std::vector<part> eqs;
        double probes{1};                 // the key prefixes the lists make
        const key_pred* lo{nullptr};      // in the column's order, not the key's
        const key_pred* hi{nullptr};
    };
    std::vector<path> paths;
    const index_desc* pk = r.primary();
    {
        path own;
        if (pk)
        {
            own.key = pk->columns;
            own.desc = pk->desc;
        }
        paths.push_back(std::move(own));
    }
    if (m_o.enable_indexscan && !remote)
        for (const index_desc& x : r.indexes)
            if (tree_index(x) && (!expression_index(x) || expr_keys.count(&x)))
            {
                path p;
                p.idx = &x;
                p.key = expression_index(x) ? expr_keys[&x] : x.columns;
                p.desc = x.desc;
                paths.push_back(std::move(p));
            }
    for (path& p : paths)
    {
        p.desc.resize(p.key.size(), false);
        p.rows = total;
        for (size_t k = 0; k < p.key.size(); ++k)
        {
            const auto col = static_cast<uint16_t>(p.key[k]);
            const key_pred* eq = nullptr;
            for (const key_pred& x : kp)
                if (x.attno == col && x.op == "=")
                    eq = &x;
            if (eq)
            {
                p.eqs.push_back({eq});
                continue;
            }
            // A list of this column, or a row list of this one and the key's next columns in any order.
            const list_pred* list = nullptr;
            for (const list_pred& l : lp)
                if (!list && k + l.attnos.size() <= p.key.size() &&
                    std::is_permutation(l.attnos.begin(), l.attnos.end(), p.key.begin() + static_cast<ptrdiff_t>(k),
                                        p.key.begin() + static_cast<ptrdiff_t>(k + l.attnos.size()),
                                        [](uint16_t a, int16_t b) { return a == static_cast<uint16_t>(b); }))
                    list = &l;
            if (list)
            {
                for (size_t j = 0; j < list->attnos.size(); ++j)
                {
                    const auto c = static_cast<uint16_t>(p.key[k + j]);
                    const auto at = std::find(list->attnos.begin(), list->attnos.end(), c) - list->attnos.begin();
                    p.eqs.push_back({nullptr, list, static_cast<uint16_t>(at)});
                }
                k += list->attnos.size() - 1;
                p.probes *= keys_of(*list);
                continue;
            }
            for (const key_pred& x : kp)
                if (x.attno == col)
                {
                    if ((x.op == ">" || x.op == ">=") && !p.lo)
                        p.lo = &x;
                    if ((x.op == "<" || x.op == "<=") && !p.hi)
                        p.hi = &x;
                }
            break;
        }
        const bool unique_hit = p.eqs.size() == p.key.size() && !p.key.empty() && (!p.idx || p.idx->unique);
        if (unique_hit)
            p.rows = p.probes;
        else if (st)
        {
            // ANALYZE's figures: a constant's own share, a parameter's or a list's the column's average.
            for (const part& x : p.eqs)
                if (x.eq && x.eq->attno >= first_expr)
                    p.rows *= eq_selectivity;   // an expression has no figures: ANALYZE gathers the columns'
                else if (x.eq)
                    p.rows *= eq_share(*st, static_cast<uint16_t>(x.eq->attno - 1), r.columns[x.eq->attno - 1u].type,
                                       constant_text(*x.eq->value), m_o.time_zone);
                else
                {
                    const uint16_t a = x.list->attnos[x.of];
                    p.rows *= eq_share(*st, static_cast<uint16_t>(a - 1), r.columns[a - 1u].type, std::nullopt,
                                       m_o.time_zone);
                }
            p.rows *= p.probes;
            if (p.lo || p.hi)
            {
                const key_pred* any = p.lo ? p.lo : p.hi;
                const auto text = [](const key_pred* k) { return k ? constant_text(*k->value) : std::nullopt; };
                const bool known = (!p.lo || text(p.lo)) && (!p.hi || text(p.hi)) && any->attno < first_expr;
                p.rows *= known ? range_share(*st, static_cast<uint16_t>(any->attno - 1), r.columns[any->attno - 1u].type,
                                              text(p.lo), p.lo && p.lo->op == ">=", text(p.hi), p.hi && p.hi->op == "<=",
                                              m_o.time_zone)
                        : p.lo && p.hi ? range_selectivity * range_selectivity * 2
                                       : range_selectivity;
            }
        }
        else
        {
            for (size_t k = 0; k < p.eqs.size(); ++k)
                p.rows *= eq_selectivity;
            p.rows *= p.probes;
            if (p.lo && p.hi)
                p.rows *= range_selectivity * range_selectivity * 2;
            else if (p.lo || p.hi)
                p.rows *= range_selectivity;
        }
        p.rows = std::max(1.0, std::min(p.rows, std::max(total, p.probes)));
    }
    // The cheapest: an index read costs its rows about twice (the entry, then the row), the own tree's once, and
    // each probe past the first a descent.
    // enable_seqscan off: a read of the whole table only where nothing else reaches it, as Postgres' disable_cost.
    const auto cost = [&](const path& p) {
        const bool whole = p.eqs.empty() && !p.lo && !p.hi;
        return (p.idx ? p.rows * 2.2 + 2 : p.rows) + (p.probes - 1) * (p.idx ? 2 : 1) +
               (whole && !m_o.enable_seqscan ? 1e10 : 0);
    };
    const path* best = &paths[0];
    for (const path& p : paths)
        if ((!p.eqs.empty() || p.lo || p.hi) && cost(p) < cost(*best))
            best = &p;
    // A GIN index, when no tree key narrows the read as much: its conditions' default shares, as Postgres' matchingsel
    // (jsonb) and arraycontsel (arrays) take them without figures.  Each index's conditions are one arm.
    struct gin_arm
    {
        const index_desc* idx{nullptr};
        std::vector<gin_cond> conds;
        std::vector<const bound::expr*> exprs;   // what EXPLAIN shows as its Index Cond
        double rows{0};
        node_ptr tree;                            // a BitmapOr's arm read from a B-tree: the read planned for it
        std::vector<size_t> implied;              // the conditions a partial index's predicate is, rechecked after
    };
    std::vector<gin_arm> gin_cands;
    struct gin_index
    {
        const index_desc* idx{nullptr};
        std::vector<gin::opclass> classes;
        std::vector<bound::expr_ptr> exprs;   // an expression part's, bound for the comparison with a condition's side
        std::vector<std::string> pred;        // a partial index's predicate, a conjunct each as EXPLAIN shows it
    };
    std::vector<gin_index> gin_indexes;
    if (m_o.enable_indexscan)
        for (const index_desc& x : r.indexes)
        {
            if (remote || !gist::keyed_items(x.method) || !x.valid)
                continue;
            gin_index gi;
            gi.idx = &x;
            bool usable = true;
            // A partial index serves a query whose conditions hold each conjunct of its predicate, as they are.
            if (x.where_sql)
            {
                bound::expr_ptr w;
                if (!bind_text(*x.where_sql, r, type_ref{types::bool_, -1}, w))
                    continue;
                move_to_rte(*w, rte);
                std::vector<const bound::expr*> parts;
                conjuncts(w.get(), parts);
                for (const bound::expr* c : parts)
                    gi.pred.push_back(deparse(*c, q));
            }
            for (size_t k = 0; k < x.columns.size() && usable; ++k)
            {
                gin::opclass c{};
                std::string state, msg;
                type_oid t = 0;
                bound::expr_ptr b;
                if (x.columns[k] > 0)
                    t = r.columns[static_cast<size_t>(x.columns[k] - 1)].type.oid;
                else if (k < x.exprs.size() && bind_text(x.exprs[k], r, std::nullopt, b))
                {
                    move_to_rte(*b, rte);
                    t = b->type.oid;
                }
                else
                    return false;
                usable = gist::index_class(x.am.empty() ? x.method : x.am, k < x.opclass.size() ? x.opclass[k] : std::string(), t,
                                           std::string(), true, c, state, msg);
                gi.classes.push_back(c);
                gi.exprs.push_back(std::move(b));
            }
            if (usable)
                gin_indexes.push_back(std::move(gi));
        }
    // The conditions of `es` one index serves, all of them or (`whole`) none.
    const auto arm_of = [&](const gin_index& gi, const std::vector<const bound::expr*>& es, bool whole, gin_arm& arm) {
        arm = gin_arm{gi.idx, {}, {}, total, nullptr, {}};
        for (const std::string& p : gi.pred)
        {
            size_t i = 0;
            while (i < es.size() && deparse(*es[i], q) != p)
                ++i;
            if (i == es.size())
                return false;
            arm.implied.push_back(i);
        }
        for (size_t i = 0; i < es.size(); ++i)
        {
            gin_cond g;
            // A constant jsonpath the index draws nothing from reads every row: no condition of the index then.
            const auto draws = [](const gin_cond& c) {
                std::vector<jsonpath::gin_node> nodes;
                const auto text = (c.op == "@?" || c.op == "@@") ? constant_text(*c.value) : std::nullopt;
                return !text || jsonpath::gin_query(*text, c.op == "@?", c.cls == gin::opclass::jsonb_path_ops, nodes) >= 0;
            };
            if (!as_gin_cond(*es[i], rte, *gi.idx, gi.classes, gi.exprs, g) || !at_open(*g.value) || !draws(g))
            {
                if (whole)
                    return false;
                continue;
            }
            g.pred = i;
            arm.rows *= g.cls == gin::opclass::array_ops ? 0.005 : 0.01;
            arm.conds.push_back(std::move(g));
            arm.exprs.push_back(es[i]);
        }
        arm.rows = std::max(1.0, arm.rows);
        return !arm.conds.empty();
    };
    for (const gin_index& gi : gin_indexes)
        if (gin_arm arm; arm_of(gi, preds, false, arm))
            gin_cands.push_back(std::move(arm));
    // The most narrowing index first; another joins it (BitmapAnd) while it spares at least 50 rows' rechecks, as
    // Postgres adds an index to a BitmapAnd only while it costs less than the heap reads it saves.
    // Between equals, jsonb_path_ops: its index holds one item per value rather than one per key and value.
    const auto path_only = [](const gin_arm& a) {
        return std::all_of(a.conds.begin(), a.conds.end(),
                           [](const gin_cond& g) { return g.cls == gin::opclass::jsonb_path_ops; });
    };
    std::stable_sort(gin_cands.begin(), gin_cands.end(), [&](const gin_arm& a, const gin_arm& b) {
        return a.rows < b.rows || (a.rows == b.rows && path_only(a) && !path_only(b));
    });
    std::vector<gin_arm> gin_arms;
    double gin_rows = total;
    std::set<size_t> covered;
    for (gin_arm& a : gin_cands)
    {
        // Only conditions no index before it serves: a second index over the same column narrows nothing more.
        gin_arm fresh{a.idx, {}, {}, total, nullptr, a.implied};
        for (size_t c = 0; c < a.conds.size(); ++c)
            if (!covered.count(a.conds[c].pred))
            {
                fresh.rows *= a.conds[c].cls == gin::opclass::array_ops ? 0.005 : 0.01;
                fresh.conds.push_back(a.conds[c]);
                fresh.exprs.push_back(a.exprs[c]);
            }
        if (fresh.conds.empty())
            continue;
        fresh.rows = std::max(1.0, fresh.rows);
        const double share = fresh.rows / std::max(1.0, total);
        if (!gin_arms.empty() && gin_rows * (1 - share) < 50)
            break;
        gin_rows = gin_arms.empty() ? fresh.rows : std::max(1.0, gin_rows * share);
        for (const gin_cond& g : fresh.conds)
            covered.insert(g.pred);
        gin_arms.push_back(std::move(fresh));
    }
    // An OR whose every branch one GIN index serves whole: a BitmapOr of them, when it reads fewer rows.
    bool gin_or = false;
    size_t or_pred = 0;
    std::vector<gin_arm> or_arms;
    double or_rows = total;
    // A branch whose every condition is one a tree key takes: the read the planner takes for that branch alone.
    const auto keyed = [&](const std::vector<const bound::expr*>& es) {
        return m_o.enable_indexscan && !remote && std::all_of(es.begin(), es.end(), [&](const bound::expr* x) {
            key_pred k;
            list_pred l;
            return as_key_pred(*x, rte, k, key_exprs, first_expr) || as_list_pred(*x, rte, l);
        });
    };
    for (size_t i = 0; i < preds.size(); ++i)
    {
        if (preds[i]->k != bound::kind::or_)
            continue;
        std::vector<gin_arm> arms;
        double rows = 0;
        for (const auto& b : static_cast<const bound::list&>(*preds[i]).args)
        {
            std::vector<const bound::expr*> es;
            conjuncts(b.get(), es);
            gin_arm best_arm;
            for (const gin_index& gi : gin_indexes)
                if (gin_arm arm; gi.pred.empty() && arm_of(gi, es, true, arm) && (!best_arm.idx || arm.rows < best_arm.rows))
                    best_arm = std::move(arm);
            if (rel_plan sub; keyed(es))
            {
                if (!relation_access(q, rte, es, outer, sub))
                    return false;
                const index_desc* by = nullptr;
                if (sub.n->kind == node_kind::index_scan)
                {
                    for (const index_desc& x : r.indexes)
                        if (x.tree == static_cast<const index_scan_node&>(*sub.n).index)
                            by = &x;
                }
                else if (sub.n->kind == node_kind::scan)
                {
                    const key_range& kr = static_cast<const scan_node&>(*sub.n).range;
                    by = kr.lower || kr.upper ? pk : nullptr;
                }
                if (by && (!best_arm.idx || sub.reads() < best_arm.rows))
                {
                    best_arm = gin_arm{};
                    best_arm.idx = by;
                    best_arm.rows = sub.reads();
                    best_arm.tree = std::move(sub.n);
                }
            }
            if (!best_arm.idx)
            {
                arms.clear();
                break;
            }
            rows += best_arm.rows;
            arms.push_back(std::move(best_arm));
        }
        rows = std::min(rows, total);
        if (!arms.empty() && rows < or_rows && (gin_arms.empty() || rows < gin_rows))
        {
            or_arms = std::move(arms);
            or_rows = rows;
            or_pred = i;
            gin_or = true;
        }
    }
    if (gin_or)
    {
        gin_arms = std::move(or_arms);
        gin_rows = or_rows;
    }
    const bool by_gin = !gin_arms.empty() && ((best->idx == nullptr && best->eqs.empty() && !best->lo && !best->hi) ||
                                              gin_rows * 2.2 + 2 < cost(*best));
    if (by_gin)
        best = &paths[0];
    // The range's bounds; on a descending column the column's lower bound is the key's upper one.
    key_range range;
    std::set<size_t> used;
    // Conditions the range's rows already count though the filter tests them again (a column that may be NULL, a
    // pattern whose bounds the range is).
    std::set<const bound::expr*> counted;
    const bool flip = best->eqs.size() < best->desc.size() && best->desc[best->eqs.size()];
    const key_pred* key_lo = flip ? best->hi : best->lo;
    const key_pred* key_hi = flip ? best->lo : best->hi;
    // Each list once, its tuples' values in the key's column order; a bound's column a list gives holds no program.
    // A bound's value is encoded in its key column's collation, whatever the value's own is.
    const auto key_coll = [&](size_t k) -> uint32_t {
        if (k >= best->key.size())
            return 0;
        const auto a = static_cast<uint16_t>(best->key[k]);
        return a < first_expr ? r.columns[a - 1u].type.coll : implicit_collation(*key_exprs[a - first_expr]);
    };
    const auto in_key_coll = [&](program& pr, size_t k) {
        if (collatable(pr.type.oid))
            pr.type.coll = key_coll(k);
    };
    std::set<const list_pred*> listed;
    for (size_t k = 0; k < best->eqs.size(); ++k)
        if (const part& x = best->eqs[k]; x.list && listed.insert(x.list).second)
        {
            key_list kl;
            kl.at = static_cast<uint16_t>(k);
            if (x.list->array)
            {
                program pr;
                if (!compile(*x.list->array, outer, pr))
                    return false;
                pr.type.coll = key_coll(k);
                kl.array = std::move(pr);
            }
            for (const auto& row : x.list->rows)
            {
                std::vector<program> t;
                for (size_t j = 0; j < x.list->attnos.size(); ++j)
                {
                    program pr;
                    if (!compile(*row[best->eqs[k + j].of], outer, pr))
                        return false;
                    in_key_coll(pr, k + j);
                    t.push_back(std::move(pr));
                }
                kl.rows.push_back(std::move(t));
            }
            range.lists.push_back(std::move(kl));
            used.insert(x.list->pred);
        }
    range.prefix = static_cast<uint16_t>(best->eqs.size());
    const auto bound_of = [&](const key_pred* last, std::optional<key_bound>& into) {
        key_bound kb;
        for (const part& x : best->eqs)
        {
            program pr;
            if (x.eq)
            {
                if (!compile(*x.eq->value, outer, pr))
                    return false;
                in_key_coll(pr, kb.columns.size());
                used.insert(x.eq->pred);
            }
            kb.columns.push_back(std::move(pr));
        }
        if (last)
        {
            program pr;
            if (!compile(*last->value, outer, pr))
                return false;
            in_key_coll(pr, kb.columns.size());
            kb.columns.push_back(std::move(pr));
            kb.inclusive = last->op == ">=" || last->op == "<=";
            // A range on a column that can be NULL is tested again (NULLs sort after every value); a pattern's bound is no
            // condition of the query and goes to EXPLAIN alone.
            if ((last->attno < first_expr && r.columns[static_cast<size_t>(last->attno - 1)].not_null) ||
                (!best->idx && pk) || last->pred >= preds.size())
                used.insert(last->pred);
            else
                counted.insert(preds[last->pred]);
            if (last->pred >= preds.size())
                counted.insert(derived_from[last->pred - preds.size()]);
        }
        into = std::move(kb);
        return true;
    };
    if (!by_gin && (!best->eqs.empty() || key_lo))
        if (!bound_of(key_lo, range.lower))
            return false;
    if (!by_gin && (!best->eqs.empty() || key_hi))
        if (!bound_of(key_hi, range.upper))
            return false;
    for (size_t k = 0; k < best->eqs.size() + (key_lo || key_hi ? 1 : 0) && k < best->desc.size(); ++k)
        range.desc.push_back(best->desc[k]);
    // The order the rows come in: the key's columns after the equality prefix, from its first list on.
    size_t ordered_from = best->eqs.size();
    for (size_t k = 0; k < best->eqs.size() && ordered_from == best->eqs.size(); ++k)
        if (best->eqs[k].list)
            ordered_from = k;
    for (size_t k = ordered_from; k < best->key.size() && !by_gin && best->key[k] < first_expr; ++k)
        out.order.emplace_back(rte, static_cast<uint16_t>(best->key[k]), best->desc[k]);
    std::vector<const bound::expr*> rest, key_conds;
    for (size_t i = 0; i < preds.size(); ++i)
        (used.count(i) ? key_conds : rest).push_back(preds[i]);
    // A GIN read keeps every condition in its filter: the rows its keys find are rechecked (Postgres' Recheck Cond).
    std::vector<const bound::expr*> recheck;
    if (by_gin)
    {
        rest.clear();
        // In the arms' order, as Postgres lists a BitmapAnd's conditions.
        std::set<size_t> taken;
        if (gin_or)
            taken.insert(or_pred);
        else
            for (const gin_arm& a : gin_arms)
            {
                for (const gin_cond& g : a.conds)
                    taken.insert(g.pred);
                taken.insert(a.implied.begin(), a.implied.end());
            }
        if (gin_or)
            recheck.push_back(preds[or_pred]);
        else
        {
            for (const gin_arm& a : gin_arms)
                for (const gin_cond& g : a.conds)
                    recheck.push_back(preds[g.pred]);
            // A partial index's predicate after the index conditions, as Postgres adds it to the Recheck Cond.
            for (const gin_arm& a : gin_arms)
                for (const size_t i : a.implied)
                    if (std::find(recheck.begin(), recheck.end(), preds[i]) == recheck.end())
                        recheck.push_back(preds[i]);
        }
        for (size_t i = 0; i < preds.size(); ++i)
            if (!taken.count(i))
                rest.push_back(preds[i]);
    }
    if (r.k == relation_desc::kind::materialized_view && !r.populated && m_root.unpopulated.empty())
        m_root.unpopulated = r.name;
    for (const size_t u : used)
        if (u >= preds.size())
            key_conds.push_back(derived_conds[u - preds.size()]);
    // The scan gives every column of the stored row, and the row id when a change needs it as its key.
    std::vector<type_ref> table_columns;
    std::vector<uint16_t> columns;
    for (size_t i = 0; i < r.columns.size(); ++i)
    {
        table_columns.push_back(r.columns[i].type);
        columns.push_back(static_cast<uint16_t>(i));
    }
    std::vector<type_ref> given = table_columns;
    out.base_rte = rte;
    add_columns(out, rte, table_columns);
    if (r.hidden_key && (m_rowid_rte == rte || e.wants_row_id))
    {
        columns.push_back(hidden_row_id);
        given.push_back({types::int8, -1});
        out.l.cols[{rte, 0}] = out.width;
        out.width = static_cast<uint16_t>(out.width + 1);
    }
    std::optional<program> filter;
    if (!rest.empty() || !recheck.empty())
    {
        std::vector<const bound::expr*> all = recheck;
        all.insert(all.end(), rest.begin(), rest.end());
        program pr;
        if (!compile_all(all, with_outer(out.l, outer), pr))
            return false;
        filter = std::move(pr);
    }
    const std::string& alias = e.through_view ? e.view_from_alias : shown_alias(q, rte);
    const std::string on = " on " + r.name + (!alias.empty() && alias != r.name ? " " + alias : "");
    if (by_gin)
    {
        auto s = make<gin_scan_node>();
        s->table = r.tree;
        std::vector<std::unique_ptr<node>> index_nodes;
        for (gin_arm& a : gin_arms)
        {
            for (const gin_cond& g : a.conds)
            {
                gin_scan_node::condition c;
                if (!compile(*g.value, outer, c.value))
                    return false;
                c.index = a.idx->tree;
                c.part = g.part;
                c.cls = g.cls;
                c.op = g.op;
                c.type = g.type;
                c.spans = a.idx->columns.size() == 1 && gist::spans_in_entry(std::span<const gin::opclass>(&g.cls, 1)) &&
                          std::none_of(r.constraints.begin(), r.constraints.end(), [&](const constraint_desc& x) {
                              return x.k == constraint_desc::kind::exclusion && x.index == a.idx->id;
                          });
                s->conds.push_back(std::move(c));
            }
            if (gin_or)
                s->arm_end.push_back(static_cast<uint16_t>(s->conds.size()));
            auto ix = make<gin_index_node>();
            ix->label = " on " + a.idx->name;
            ix->rows = a.rows;
            filter_detail(*ix, "Index Cond", a.exprs, q);
            if (gin_or)
            {
                std::optional<gin_scan_node::tree_read> tr;
                if (a.tree)
                {
                    tr.emplace();
                    tr->tree = a.idx->primary ? r.tree : a.idx->tree;
                    tr->index = !a.idx->primary;
                    tr->range = a.idx->primary ? std::move(static_cast<scan_node&>(*a.tree).range)
                                               : std::move(static_cast<index_scan_node&>(*a.tree).range);
                    for (std::string& d : a.tree->details)
                        if (d.starts_with("Index Cond"))
                            ix->details.push_back(std::move(d));
                }
                s->arm_trees.push_back(std::move(tr));
            }
            index_nodes.push_back(std::move(ix));
        }
        s->table_columns = table_columns;
        s->missing = missing_values_of(r);
        s->columns = columns;
        s->filter = std::move(filter);
        s->label = on;
        filter_detail(*s, "Recheck Cond", recheck, q);
        std::unique_ptr<node> ix;
        if (index_nodes.size() == 1)
            ix = std::move(index_nodes[0]);
        else
        {
            auto both = make<gin_index_node>();
            both->how = gin_or ? gin_index_node::combine::or_ : gin_index_node::combine::and_;
            both->rows = gin_rows;
            both->children = std::move(index_nodes);
            ix = std::move(both);
        }
        s->children.push_back(std::move(ix));
        out.n = std::move(s);
    }
    else if (!best->idx)
    {
        auto s = make<scan_node>();
        forget(s.get());
        s->tree = r.tree;
        s->table_columns = table_columns;
        s->missing = missing_values_of(r);
        s->columns = columns;
        const bool keyed = range.lower || range.upper;
        s->point = pk && !best->key.empty() && best->eqs.size() == best->key.size() && !key_lo && !key_hi;
        s->range = std::move(range);
        s->filter = std::move(filter);
        s->label = keyed && pk ? " using " + pk->name + on : on;
        if (remote)
        {
            s->remote = r.place;
            s->remote_table = part_table(r.id);
            for (const column_desc& c : r.columns)
                s->remote_names.push_back(c.dropped ? std::string() : quote_identifier(c.name));
            if (pk)
                for (const int16_t c : pk->columns)
                    s->remote_order.push_back(quote_identifier(r.columns[static_cast<size_t>(c - 1)].name));
            if (std::find(m_root.part_slots.begin(), m_root.part_slots.end(), r.place - 1) == m_root.part_slots.end())
                m_root.part_slots.push_back(r.place - 1);
            if (std::find(m_root.part_reads.begin(), m_root.part_reads.end(), r.place - 1) == m_root.part_reads.end())
                m_root.part_reads.push_back(r.place - 1);
        }
        filter_detail(*s, "Index Cond", key_conds, q);
        if (reads_noted(q))
            m_scan_levels[s.get()] = {&q, rte};
        out.reverse = &s->reverse;
        out.n = std::move(s);
    }
    else
    {
        auto s = make<index_scan_node>();
        forget(s.get());
        s->index = best->idx->tree;
        s->table = r.tree;
        for (const int16_t a : best->key)
            s->index_columns.push_back(key_type(static_cast<uint16_t>(a)));
        if (pk)
            for (const int16_t a : pk->columns)
                s->index_columns.push_back(r.columns[static_cast<size_t>(a - 1)].type);
        else
            s->index_columns.push_back({types::int8, -1});
        s->table_columns = table_columns;
        s->missing = missing_values_of(r);
        s->columns = columns;
        s->range = std::move(range);
        s->filter = std::move(filter);
        s->label = " using " + best->idx->name + on;
        filter_detail(*s, "Index Cond", key_conds, q);
        if (reads_noted(q))
            m_scan_levels[s.get()] = {&q, rte};
        // FOR UPDATE locks the stored row, so only a plain SELECT may read the entry alone.
        if (reads_noted(q) && q.locks.empty())
        {
            auto& [at, own] = m_entry_attnos[s.get()];
            own = best->key.size();
            for (const int16_t a : best->key)
                at.push_back(a > 0 && static_cast<uint16_t>(a) < first_expr ? a : int16_t{0});
            if (pk)
                at.insert(at.end(), pk->columns.begin(), pk->columns.end());
            else
                at.push_back(0);
        }
        out.reverse = &s->reverse;
        out.n = std::move(s);
    }
    filter_detail(*out.n, "Filter", rest, q);
    const double found = by_gin ? gin_rows : best->rows;
    out.n->out = given;
    double share = 1;
    for (const bound::expr* x : rest)
        if (!counted.count(x))
            share *= std::clamp(filter_share(*x, rte, r, st), 0.0, 1.0);
    out.rows = std::max(1.0, found * share);
    // The node's rows are those its filter lets through, as Postgres' scan shows them.
    out.n->rows = out.rows;
    out.read = found;
    out.n->width = width_of(given);
    out.own = preds;
    return true;
}

double planner::filter_share(const bound::expr& e, uint16_t rte, const relation_desc& r, const table_stats* st) const
{
    const auto column_of = [&](const bound::expr& x) -> uint16_t {
        const bound::expr& c = under_relabel(x);
        if (c.k != bound::kind::column)
            return 0;
        const auto& cc = static_cast<const bound::column&>(c);
        return cc.levels_up == 0 && cc.rte == rte && cc.attno >= 1 && cc.attno <= r.columns.size() ? cc.attno : 0;
    };
    key_pred k;
    if (as_key_pred(e, rte, k) && k.attno >= 1 && k.attno <= r.columns.size())
    {
        const auto a = static_cast<uint16_t>(k.attno - 1);
        const type_ref t = r.columns[a].type;
        const std::optional<std::string> v = constant_text(*k.value);
        if (k.op == "=")
            return st ? eq_share(*st, a, t, v, m_o.time_zone) : eq_selectivity;
        if (!st || !v)
            return range_selectivity;
        const bool lo = k.op == ">" || k.op == ">=";
        return range_share(*st, a, t, lo ? v : std::nullopt, k.op == ">=", lo ? std::nullopt : v, k.op == "<=",
                           m_o.time_zone);
    }
    if (e.k == bound::kind::call)
    {
        const auto& c = static_cast<const bound::call&>(e);
        if (c.args.size() == 2 && (c.op == "<>" || c.op == "!="))
        {
            const uint16_t a = column_of(*c.args[0]) ? column_of(*c.args[0]) : column_of(*c.args[1]);
            const bound::expr& v = *c.args[column_of(*c.args[0]) ? 1 : 0];
            if (a && st && a <= st->columns.size())
                return 1.0 - eq_share(*st, static_cast<uint16_t>(a - 1), r.columns[a - 1u].type, constant_text(v),
                                      m_o.time_zone) - st->columns[a - 1u].null_frac;
            return 1.0 - eq_selectivity;
        }
        prefix_pred pp;
        if (as_prefix_pred(e, rte, pp))
            return eq_selectivity;   // Postgres' DEFAULT_MATCH_SEL
        return other_selectivity;
    }
    if (e.k == bound::kind::null_test)
    {
        const auto& t = static_cast<const bound::test&>(e);
        const uint16_t a = t.arg ? column_of(*t.arg) : 0;
        const double nulls = a && st && a <= st->columns.size() ? st->columns[a - 1u].null_frac : eq_selectivity;
        return t.negated ? 1.0 - nulls : nulls;
    }
    return other_selectivity;
}

bool planner::base(const query& q, uint16_t rte, const std::vector<const bound::expr*>& preds, const layout& outer,
                   rel_plan& out)
{
    const range_entry& e = q.rtable[rte];
    std::vector<const bound::expr*> filters = preds;
    switch (e.t)
    {
    case range_entry::type::relation:
        if (e.rel->k == relation_desc::kind::partitioned)
            return partitioned(q, rte, preds, outer, out);
        if (e.rel->k != relation_desc::kind::system)
        {
            if (e.security_quals.empty())
                return relation_access(q, rte, preds, outer, out);
            // Row security's conditions come before any other, so no row they hide reaches the query's own.
            std::vector<const bound::expr*> all;
            for (const auto& x : e.security_quals)
                all.push_back(x.get());
            all.insert(all.end(), preds.begin(), preds.end());
            return relation_access(q, rte, all, outer, out);
        }
        {
            // A system catalog is made whole when read; its conditions filter it.
            auto sc = make<system_scan_node>();
            sc->relation = e.rel->id;
            for (const column_desc& c : e.rel->columns)
                sc->out.push_back(c.type);
            sc->rows = 100;
            sc->label = " on " + e.rel->name;
            out.rows = 100;
            add_columns(out, rte, sc->out);
            out.n = std::move(sc);
        }
        break;
    case range_entry::type::values:
    {
        auto v = make<values_node>();
        for (const auto& row : e.values)
        {
            std::vector<program> ps;
            for (size_t i = 0; i < row.size(); ++i)
            {
                program p;
                const bound::expr* x = row[i].get();
                if (x->k == bound::kind::default_)
                {
                    // DEFAULT in an INSERT's VALUES is the column's default, NULL without one.
                    bound::constant null;
                    null.null = true;
                    null.type = x->type;
                    const bound::expr* d = &null;
                    if (m_dml && i < m_dml->insert_columns.size() && m_defaults[m_dml->insert_columns[i]])
                        d = m_defaults[m_dml->insert_columns[i]].get();
                    if (!compile(*d, outer, p))
                        return false;
                }
                else if (!compile(*x, outer, p))
                    return false;
                ps.push_back(std::move(p));
            }
            v->rows.push_back(std::move(ps));
        }
        // Postgres names a VALUES of more than one row "*VALUES*", the next ones "*VALUES*_1" and on.
        if (e.values.size() > 1)
            v->label = " on \"*VALUES*" + (m_values_named ? "_" + std::to_string(m_values_named) : std::string()) + "\"";
        m_values_named += e.values.size() > 1;
        v->out = e.types;
        v->node::rows = static_cast<double>(e.values.size());
        out.rows = static_cast<double>(e.values.size());
        out.n = std::move(v);
        add_columns(out, rte, e.types);
        break;
    }
    case range_entry::type::subquery:
    {
        // A lateral subquery reads this level's earlier items as its outer level; any other the level around this.
        node_ptr n;
        double rows = 0;
        const auto pushed = e.lateral ? std::vector<const bound::expr*>{} : push_into(*e.sub, rte, 0, filters);
        if (!plan_query(*e.sub, e.lateral ? deeper(outer) : outer, n, rows, pushed))
            return false;
        out.n = std::move(n);
        out.rows = rows;
        add_columns(out, rte, e.types);
        break;
    }
    case range_entry::type::function:
    {
        if (e.routine_value)
        {
            // A LANGUAGE sql or plpgsql call: its value the row, or its array's elements the rows.
            auto f = make<function_scan_node>();
            if (!compile(*e.functions[0], outer, f->value.emplace()))
                return false;
            f->elements = e.routine_set;
            f->ordinality = e.ordinality;
            f->out = e.types;
            f->expand_row = e.expand_row;
            f->rows = e.routine_set ? default_rows : 1;
            f->label = " on " + e.function_name + " " + e.alias;
            out.rows = f->rows;
            out.n = std::move(f);
            add_columns(out, rte, e.types);
            break;
        }
        for (const auto& fx : e.functions)
            if (fx->k != bound::kind::call)
                return fail("0A000", "ROWS FROM of something other than a function call is not supported");
        if (e.functions.size() > 1)
        {
            // Several functions read in step, the shorter ones NULL past their end, the ordinality after them all.
            auto z = make<zip_node>();
            size_t at = 0;
            for (const auto& fx : e.functions)
            {
                const auto& c = static_cast<const bound::call&>(*fx);
                auto f = make<function_scan_node>();
                f->func = c.func;
                for (const auto& a : c.args)
                {
                    program p;
                    if (!compile(*a, outer, p))
                        return false;
                    f->args.push_back(std::move(p));
                }
                if (!call_domains(c, outer, *f))
                    return false;
                const size_t w = c.func && c.func->out_columns.size() > 1 ? c.func->out_columns.size() : 1;
                f->out.assign(e.types.begin() + static_cast<std::ptrdiff_t>(at),
                              e.types.begin() + static_cast<std::ptrdiff_t>(at + w));
                at += w;
                f->rows = default_rows;
                f->label = " on " + std::string(c.func ? c.func->name : "function");
                z->children.push_back(std::move(f));
            }
            z->ordinality = e.ordinality;
            z->out = e.types;
            z->rows = default_rows;
            z->label = " on " + e.alias;
            out.n = std::move(z);
            add_columns(out, rte, e.types);
            break;
        }
        const auto& c = static_cast<const bound::call&>(*e.functions[0]);
        auto f = make<function_scan_node>();
        f->func = c.func;
        for (const auto& a : c.args)
        {
            program p;
            if (!compile(*a, outer, p))
                return false;
            f->args.push_back(std::move(p));
        }
        f->ordinality = e.ordinality;
        f->out = e.types;
        if (!call_domains(c, outer, *f))
            return false;
        if (c.func && c.func->routine)
            f->record_names = e.routine_names;
        else if (e.record_columns)
            f->record_names.assign(e.names.begin(), e.names.end() - (e.ordinality ? 1 : 0));
        f->expand_row = e.expand_row;
        f->rows = default_rows;
        f->label = " on " + std::string(c.func ? c.func->name : "function") + " " + e.alias;
        out.n = std::move(f);
        add_columns(out, rte, e.types);
        break;
    }
    case range_entry::type::cte:
    {
        if (e.worktable)
        {
            // The recursive term's reference to its own query: the rows of the round before.
            const auto it = m_worktables.find(e.cte_name);
            if (it == m_worktables.end())
                return fail("XX000", "a WITH RECURSIVE reference outside its recursive term");
            auto w = make<worktable_scan_node>();
            w->id = it->second;
            w->out = e.types;
            w->rows = default_rows / 10;
            w->label = " on " + e.cte_name + (e.alias != e.cte_name ? " " + e.alias : "");
            out.rows = w->rows;
            out.n = std::move(w);
            add_columns(out, rte, e.types);
            break;
        }
        const query& owner = e.cte_owner ? *e.cte_owner : q;
        const cte_entry& ce = owner.ctes[static_cast<size_t>(e.cte_index)];
        if (ce.q->cmd != query::command::select && ce.q->cmd != query::command::values &&
            !m_ctes.contains(std::make_pair(&owner, e.cte_index)))
            return fail("0A000", "WITH holding INSERT, UPDATE or DELETE below the top level is not supported");
        double rows = 0;
        // A WITH query of an outer level is computed once for the statement and read here, never planned in place.
        if (!ce.materialize && ce.references <= 1 && &owner == &q)
        {
            // Used once: planned in place, as Postgres 12 inlines it, with the conditions on it inside.
            node_ptr n;
            const auto pushed = push_into(*ce.q, rte, 1, filters);
            if (!plan_query(*ce.q, deeper(outer), n, rows, pushed))
                return false;
            out.n = std::move(n);
        }
        else
        {
            // Computed once into a materialize subplan, which every reference reads from the start.
            const auto key = std::make_pair(&owner, e.cte_index);
            auto it = m_ctes.find(key);
            if (it == m_ctes.end())
            {
                node_ptr n;
                if (ce.recursive)
                {
                    // The non-recursive term, then the recursive one with its reference as the worktable.
                    node_ptr l, r;
                    double lr = 0, rr = 0;
                    if (!plan_query(*ce.q->set_left, deeper(outer), l, lr))
                        return false;
                    const uint32_t id = ++m_next_worktable;
                    const auto saved = m_worktables.find(ce.name) != m_worktables.end()
                                           ? std::optional<uint32_t>(m_worktables[ce.name])
                                           : std::nullopt;
                    m_worktables[ce.name] = id;
                    const bool ok = plan_query(*ce.q->set_right, deeper(outer), r, rr);
                    if (saved)
                        m_worktables[ce.name] = *saved;
                    else
                        m_worktables.erase(ce.name);
                    if (!ok)
                        return false;
                    // UNION without ALL keeps the rows seen in a hash table, as Postgres does, so every column is hashed.
                    if (!ce.q->set_all)
                        for (const type_ref& t : l->out)
                            if (!hashable(t.oid))
                            {
                                fail("0A000", "could not implement recursive UNION");
                                m_err.detail = "All column datatypes must be hashable.";
                                return false;
                            }
                    auto ru = make<recursive_union_node>();
                    ru->all = ce.q->set_all;
                    ru->id = id;
                    ru->out = l->out;
                    ru->rows = std::max(1.0, lr * 10);
                    ru->width = l->width;
                    ru->children.push_back(std::move(l));
                    ru->children.push_back(std::move(r));
                    rows = ru->rows;
                    n = std::move(ru);
                }
                else if (!plan_query(*ce.q, deeper(outer), n, rows))
                    return false;
                auto m = make<materialize_node>();
                m->out = n->out;
                m->rows = rows;
                m->width = n->width;
                m->label = " " + ce.name;
                m->children.push_back(std::move(n));
                m_root.subplans.push_back(std::move(m));
                it = m_ctes.emplace(key, static_cast<uint32_t>(m_root.subplans.size() - 1)).first;
            }
            rows = m_root.subplans[it->second]->rows;
            auto s = make<cte_scan_node>();
            s->subplan = it->second;
            std::map<outer_key, type_ref> reads;
            outer_refs(*ce.q, 1, reads);
            s->correlated = !reads.empty();
            s->out = e.types;
            s->rows = rows;
            s->label = " on " + ce.name + (e.alias != ce.name ? " " + e.alias : "");
            out.n = std::move(s);
        }
        out.rows = rows;
        add_columns(out, rte, e.types);
        break;
    }
    case range_entry::type::join:
        return fail("XX000", "a join where a base relation was expected");
    }
    out.own = preds;
    if (!filters.empty())
    {
        auto f = make<filter_node>();
        if (!compile_all(filters, with_outer(out.l, outer), f->predicate))
            return false;
        filter_detail(*f, "Filter", filters, q);
        f->out = out.n->out;
        out.rows = times_other(out.rows, filters.size());
        f->rows = out.rows;
        f->children.push_back(std::move(out.n));
        out.n = std::move(f);
    }
    if (!out.n->width)
        out.n->width = width_of(out.n->out);
    return true;
}

bool planner::join(const query& q, rel_plan left, rel_plan right, range_entry::join_type t,
                   const std::vector<const bound::expr*>& preds, const layout& outer, rel_plan& out)
{
    if (t == range_entry::join_type::right)
    {
        std::swap(left, right);
        t = range_entry::join_type::left;
    }
    const join_type jt = t == range_entry::join_type::left   ? join_type::left
                         : t == range_entry::join_type::full ? join_type::full
                                                             : join_type::inner;
    const auto joined_layout = [](const rel_plan& l, const rel_plan& r) {
        rel_plan j;
        j.l = l.l;
        for (const auto& [k, col] : r.l.cols)
            j.l.cols[k] = static_cast<uint16_t>(l.width + col);
        j.width = static_cast<uint16_t>(l.width + r.width);
        j.rtes = l.rtes;
        j.rtes.insert(r.rtes.begin(), r.rtes.end());
        return j;
    };
    const auto loop = [&](rel_plan l, rel_plan r, const std::vector<const bound::expr*>& on, double rows,
                          bool reads_left) {
        rel_plan j = joined_layout(l, r);
        auto nl = make<nested_loop_node>();
        nl->type = jt;
        nl->inner_reads_left = reads_left;
        if (!on.empty())
        {
            program p;
            if (!compile_all(on, with_outer(j.l, outer), p))
                return false;
            nl->on = std::move(p);
            filter_detail(*nl, "Join Filter", on, q);
        }
        nl->out = l.n->out;
        nl->out.insert(nl->out.end(), r.n->out.begin(), r.n->out.end());
        j.rows = std::max(1.0, rows);
        nl->rows = j.rows;
        nl->width = width_of(nl->out);
        nl->children.push_back(std::move(l.n));
        nl->children.push_back(std::move(r.n));
        j.n = std::move(nl);
        out = std::move(j);
        return true;
    };
    // A lateral item reads the outer side's row: it can only be a loop's inner side.
    if (right.reads_left)
        return loop(std::move(left), std::move(right), preds, left.rows * right.rows, true);
    // A relation on the inner side read again for each outer row by its key, when that is cheaper than hashing it.
    std::vector<std::pair<const bound::expr*, const bound::expr*>> keys;
    std::vector<const bound::expr*> extra;
    const auto split_keys = [&] {
        keys.clear();
        extra.clear();
        for (const bound::expr* p : preds)
        {
            if (p->k == bound::kind::call)
            {
                const auto& c = static_cast<const bound::call&>(*p);
                // Sides of two collations stay a condition, which compares by the one that wins or refuses (42P22).
                if (c.op == "=" && c.args.size() == 2 && c.args[0]->type.oid == c.args[1]->type.oid &&
                    same_collation(implicit_collation(*c.args[0]), implicit_collation(*c.args[1])))
                {
                    if (reads_only(*c.args[0], left.rtes) && reads_only(*c.args[1], right.rtes))
                    {
                        keys.emplace_back(c.args[0].get(), c.args[1].get());
                        continue;
                    }
                    if (reads_only(*c.args[1], left.rtes) && reads_only(*c.args[0], right.rtes))
                    {
                        keys.emplace_back(c.args[1].get(), c.args[0].get());
                        continue;
                    }
                }
            }
            extra.push_back(p);
        }
    };
    split_keys();
    const bool hashable = !keys.empty() && m_o.enable_hashjoin;
    // Both sides already in the order of the keys (a scan of each by them): merged as they come, nothing built.
    const auto key_col = [&](const bound::expr* e) -> const bound::column* {
        if (e->k != bound::kind::column)
            return nullptr;
        const auto* c = static_cast<const bound::column*>(e);
        if (c->levels_up != 0)
            return nullptr;
        // NULLs have no place a merge agrees on; the key's columns are NOT NULL.
        const range_entry& re = q.rtable[c->rte];
        if (!re.rel || c->attno < 1 || static_cast<size_t>(c->attno) > re.rel->columns.size())
            return nullptr;
        const index_desc* pk = re.rel->primary();
        const bool in_pk = pk && std::find(pk->columns.begin(), pk->columns.end(), static_cast<int16_t>(c->attno)) !=
                                     pk->columns.end();
        return re.rel->columns[static_cast<size_t>(c->attno - 1)].not_null || in_pk ? c : nullptr;
    };
    const auto mergeable = [&](const rel_plan& l, const rel_plan& r) {
        if (keys.empty() || !m_o.enable_mergejoin || (jt != join_type::inner && jt != join_type::left) ||
            l.order.size() < keys.size() || r.order.size() < keys.size())
            return false;
        for (size_t i = 0; i < keys.size(); ++i)
        {
            const bound::column* a = key_col(keys[i].first);
            const bound::column* b = key_col(keys[i].second);
            const auto& [lr, la, ld] = l.order[i];
            const auto& [rr, ra, rd] = r.order[i];
            if (!a || !b || a->rte != lr || a->attno != la || b->rte != rr || b->attno != ra || ld != rd ||
                a->type.oid != b->type.oid || !same_collation(a->type.coll, b->type.coll) ||
                !same_collation(a->type.coll, q.rtable[a->rte].types[a->attno - 1u].coll) ||
                !same_collation(b->type.coll, q.rtable[b->rte].types[b->attno - 1u].coll))
                return false;
        }
        return true;
    };
    const bool merge = mergeable(left, right);
    const double merge_cost = merge ? left.rows + right.rows : INFINITY;
    if (right.base_rte >= 0 && (jt == join_type::inner || jt == join_type::left) && m_o.enable_nestloop &&
        !preds.empty())
    {
        const layout inner_outer = loop_outer(left, outer);
        std::vector<const bound::expr*> inner_preds = right.own;
        inner_preds.insert(inner_preds.end(), preds.begin(), preds.end());
        rel_plan probe;
        if (!relation_access(q, static_cast<uint16_t>(right.base_rte), inner_preds, inner_outer, probe))
            return false;
        // What each side reads, not what passes its filter: a probe of a secondary index reads the entry, then the row.
        const bool by_index = dynamic_cast<const index_scan_node*>(probe.n.get()) != nullptr;
        const double loop_cost = left.rows * (probe.reads() * (by_index ? 2.2 : 1) + 3);
        const double hash_cost = hashable ? left.rows + std::max(right.rows, right.reads()) * 1.5 + 10 : INFINITY;
        if (loop_cost < std::min(hash_cost, merge_cost) && probe.reads() < right.reads())
        {
            // Every condition is the probe's: its key or its filter, over its row and the outer one.
            const double rows = left.rows * probe.rows;
            return loop(std::move(left), std::move(probe), {}, rows, true);
        }
    }
    if (merge)
    {
        rel_plan j = joined_layout(left, right);
        auto m = make<merge_join_node>();
        m->type = jt;
        std::vector<const bound::expr*> conds;
        for (size_t i = 0; i < keys.size(); ++i)
        {
            program pl, pr;
            if (!compile(*keys[i].first, with_outer(left.l, outer), pl) ||
                !compile(*keys[i].second, with_outer(right.l, outer), pr))
                return false;
            m->left_keys.push_back(std::move(pl));
            m->right_keys.push_back(std::move(pr));
            m->desc.push_back(std::get<2>(left.order[i]));
        }
        for (const bound::expr* p : preds)
            if (std::find(extra.begin(), extra.end(), p) == extra.end())
                conds.push_back(p);
        filter_detail(*m, "Merge Cond", conds, q);
        if (!extra.empty())
        {
            program p;
            if (!compile_all(extra, with_outer(j.l, outer), p))
                return false;
            m->extra = std::move(p);
            filter_detail(*m, "Join Filter", extra, q);
        }
        // Its rows keep the left side's order, so a merge above it or ORDER BY may use that order too.
        j.order = left.order;
        j.rows = times_other(std::max(left.rows, right.rows), extra.size());
        m->out = left.n->out;
        m->out.insert(m->out.end(), right.n->out.begin(), right.n->out.end());
        m->rows = j.rows;
        m->width = width_of(m->out);
        m->children.push_back(std::move(left.n));
        m->children.push_back(std::move(right.n));
        j.n = std::move(m);
        out = std::move(j);
        return true;
    }
    // An inner join builds its hash table from the smaller side.
    if (jt == join_type::inner && right.rows > left.rows)
    {
        std::swap(left, right);
        split_keys();
    }
    if (!hashable)
    {
        // The inner side runs once per outer row; anything but a scan is computed once and read again, unless it
        // reads the worktable, which a recursive union's next round fills anew.
        if (right.n->kind != node_kind::scan && right.n->kind != node_kind::index_scan &&
            right.n->kind != node_kind::values && right.n->kind != node_kind::materialize && !reads_worktable(*right.n))
        {
            auto m = make<materialize_node>();
            m->out = right.n->out;
            m->rows = right.rows;
            m->width = right.n->width;
            m->children.push_back(std::move(right.n));
            right.n = std::move(m);
        }
        const double rows = left.rows * right.rows * (preds.empty() ? 1.0 : eq_selectivity);
        return loop(std::move(left), std::move(right), preds, rows, false);
    }
    rel_plan j = joined_layout(left, right);
    auto h = make<hash_join_node>();
    h->type = jt;
    std::vector<const bound::expr*> conds;
    for (const auto& [l, r] : keys)
    {
        program pl, pr;
        if (!compile(*l, with_outer(left.l, outer), pl) || !compile(*r, with_outer(right.l, outer), pr))
            return false;
        h->left_keys.push_back(std::move(pl));
        h->right_keys.push_back(std::move(pr));
    }
    for (const bound::expr* p : preds)
        if (std::find(extra.begin(), extra.end(), p) == extra.end())
            conds.push_back(p);
    filter_detail(*h, "Hash Cond", conds, q);
    if (!extra.empty())
    {
        program p;
        if (!compile_all(extra, with_outer(j.l, outer), p))
            return false;
        h->extra = std::move(p);
        filter_detail(*h, "Join Filter", extra, q);
    }
    j.rows = times_other(std::max(left.rows, right.rows), extra.size());
    h->out = left.n->out;
    h->out.insert(h->out.end(), right.n->out.begin(), right.n->out.end());
    h->rows = j.rows;
    h->width = width_of(h->out);
    note_join(q, h.get(), j.l, h->out.size());
    h->children.push_back(std::move(left.n));
    h->children.push_back(std::move(right.n));
    j.n = std::move(h);
    out = std::move(j);
    return true;
}

bool planner::from_item(const query& q, uint16_t rte, std::vector<const bound::expr*>& pending, const layout& outer,
                        const rel_plan* left, rel_plan& out)
{
    const range_entry& e = q.rtable[rte];
    if (e.t != range_entry::type::join)
    {
        // The predicates over this item alone go down to it.
        std::vector<const bound::expr*> mine, rest;
        const std::set<uint16_t> self{rte};
        for (const bound::expr* p : pending)
            (reads_only(*p, self) ? mine : rest).push_back(p);
        pending.swap(rest);
        // A lateral item reads the items before it through the loop's outer row.
        if (e.lateral && left)
        {
            out.reads_left = true;
            return base(q, rte, mine, loop_outer(*left, outer), out);
        }
        return base(q, rte, mine, outer, out);
    }
    // Which predicates may go below an outer join: WHERE's only to the preserved side, ON's only to the other one.
    std::vector<const bound::expr*> on;
    conjuncts(e.quals.get(), on);
    null_tests(on);
    uint16_t lr = e.left, rr = e.right;
    range_entry::join_type t = e.jt;
    if (t == range_entry::join_type::right)
    {
        std::swap(lr, rr);
        t = range_entry::join_type::left;
    }
    rel_plan l, r;
    std::vector<const bound::expr*> at_join, still;
    if (t == range_entry::join_type::inner || t == range_entry::join_type::cross)
    {
        std::vector<const bound::expr*> cand = pending;
        cand.insert(cand.end(), on.begin(), on.end());
        if (!from_item(q, lr, cand, outer, left, l) || !from_item(q, rr, cand, outer, &l, r))
            return false;
        // ON's conditions stay at this join; WHERE's that read only its two sides join here too.
        const std::set<const bound::expr*> ons(on.begin(), on.end());
        std::set<uint16_t> here = l.rtes;
        here.insert(r.rtes.begin(), r.rtes.end());
        for (const bound::expr* p : cand)
            (ons.count(p) || reads_only(*p, here) ? at_join : still).push_back(p);
        t = range_entry::join_type::inner;
    }
    else if (t == range_entry::join_type::left)
    {
        std::vector<const bound::expr*> where = pending, below = on;
        if (!from_item(q, lr, where, outer, left, l) || !from_item(q, rr, below, outer, &l, r))
            return false;
        at_join = below;
        still = where;
    }
    else
    {
        std::vector<const bound::expr*> none_l, none_r;
        if (!from_item(q, lr, none_l, outer, left, l) || !from_item(q, rr, none_r, outer, &l, r))
            return false;
        at_join = on;
        still = pending;
    }
    pending.swap(still);
    return join(q, std::move(l), std::move(r), t, at_join, outer, out);
}

namespace
{

// Types whose constants are read as the column's own for pruning: the same type, or integers of any width.
bool prunes_as(type_oid column, type_oid constant)
{
    const auto integer = [](type_oid t) { return t == types::int2 || t == types::int4 || t == types::int8; };
    return column == constant || (integer(column) && integer(constant)) ||
           ((column == types::text || column == types::varchar) && (constant == types::text || constant == types::varchar));
}

// The collation `col op k` compares in: an explicit COLLATE's, else the column's (a constant or parameter has none).
uint32_t clause_collation(const bound::expr& col, const bound::expr& k)
{
    return k.explicit_coll ? k.type.coll : col.type.coll;
}

}   // namespace

bool planner::partitioned(const query& q, uint16_t rte, const std::vector<const bound::expr*>& preds,
                          const layout& outer, rel_plan& out)
{
    const range_entry& e = q.rtable[rte];
    std::vector<const bound::expr*> all;
    for (const auto& x : e.security_quals)
        all.push_back(x.get());
    all.insert(all.end(), preds.begin(), preds.end());
    // What the conditions say of the key: `column op constant`, either way round.
    partition_router::limits lim(e.types.size());
    arena values;
    std::vector<append_node::by_param> by_params;
    for (const bound::expr* p : all)
    {
        if (p->k != bound::kind::call)
            continue;
        const auto& c = static_cast<const bound::call&>(*p);
        if (c.args.size() != 2 || !c.args[0] || !c.args[1])
            continue;
        std::string op = c.op;
        const bound::expr* col = c.args[0].get();
        const bound::expr* k = c.args[1].get();
        if (col->k == bound::kind::constant || col->k == bound::kind::param)
        {
            std::swap(col, k);
            op = op == "<" ? ">" : op == ">" ? "<" : op == "<=" ? ">=" : op == ">=" ? "<=" : op;
        }
        // A parameter of the key's own type: pruned when the statement runs.
        if (col->k == bound::kind::column && k->k == bound::kind::param && e.router &&
            (op == "=" || op == "<" || op == "<=" || op == ">" || op == ">="))
        {
            const auto& cc = static_cast<const bound::column&>(*col);
            const int number = static_cast<const bound::param&>(*k).number;
            if (!cc.levels_up && cc.rte == rte && cc.attno && cc.attno <= e.types.size() && number > 0 &&
                e.types[cc.attno - 1u].oid == k->type.oid && !k->explicit_coll &&
                e.router->prunes_in(cc.attno - 1u, clause_collation(*col, *k)))
                by_params.push_back({static_cast<uint16_t>(cc.attno - 1u),
                                     op == "<=" ? 'l' : op == ">=" ? 'g' : op[0], static_cast<uint32_t>(number - 1)});
            continue;
        }
        if (col->k != bound::kind::column || k->k != bound::kind::constant)
            continue;
        const auto& cc = static_cast<const bound::column&>(*col);
        const auto& kc = static_cast<const bound::constant&>(*k);
        if (cc.levels_up || cc.rte != rte || cc.attno == 0 || cc.attno > e.types.size() || kc.null ||
            !prunes_as(e.types[cc.attno - 1u].oid, kc.type.oid) ||
            (e.router && !e.router->prunes_in(cc.attno - 1u, clause_collation(*col, *k))))
            continue;
        const size_t a = cc.attno - 1u;
        datum d{};
        db_error de;
        if (!from_text(e.types[a], kc.text, values, d, de, m_o.time_zone))
            continue;
        if (op == "=")
        {
            lim.eq_known[a] = true;
            lim.eq[a] = d;
            continue;
        }
        std::string key;
        type_ref in = e.types[a];
        in.coll = clause_collation(*col, *k);
        row_part_key(in, d, key);
        if ((op == ">" || op == ">=") && (lim.lo[a].empty() || key > lim.lo[a]))
        {
            lim.lo[a] = key;
            lim.lo_incl[a] = op == ">=";
        }
        else if ((op == "<" || op == "<=") && (lim.hi[a].empty() || key < lim.hi[a]))
        {
            lim.hi[a] = key;
            lim.hi_incl[a] = op == "<=";
        }
    }
    const std::vector<bool> keep = e.router ? e.router->prune(lim) : std::vector<bool>(e.inh_children.size(), true);
    auto ap = make<append_node>();
    ap->out = e.types;
    if (!by_params.empty())
    {
        ap->router = e.router;
        ap->by_params = std::move(by_params);
        ap->key_types = e.types;
    }
    std::vector<const bound::expr*> above;
    bool first = true;
    double rows = 0;
    const bool one_leaf = m_leaf_rte == static_cast<int>(rte) && m_leaf >= 0;
    if (one_leaf)
    {
        // A change's leaf: read in its own columns, the table's mapped onto them, so its key and row are its own.
        const size_t li = static_cast<size_t>(m_leaf);
        const uint16_t c = e.inh_children[li];
        const std::vector<int16_t>& map = e.inh_maps[li];
        if (li < keep.size() && !keep[li])
        {
            m_leaf_pruned = true;
            out.n = make<append_node>();
            out.n->out = q.rtable[c].types;
            add_columns(out, c, q.rtable[c].types);
        }
        else
        {
            // Past the table's columns, a target's tableoid: the leaf's oid.
            std::vector<target_entry> targets(std::max<size_t>(e.types.size(), e.tableoid_attno));
            if (e.tableoid_attno > e.types.size())
            {
                auto n = std::make_unique<bound::constant>();
                n->text = std::to_string(q.rtable[c].rel->id);
                n->type = {types::oid, -1};
                targets[e.tableoid_attno - 1u].e = std::move(n);
            }
            for (size_t k = 0; k < e.types.size(); ++k)
            {
                if (k < map.size() && map[k] >= 0)
                {
                    auto col = std::make_unique<bound::column>();
                    col->rte = c;
                    col->attno = static_cast<uint16_t>(map[k] + 1);
                    col->type = q.rtable[c].types[static_cast<size_t>(map[k])];
                    targets[k].e = std::move(col);
                }
                else
                {
                    auto n = std::make_unique<bound::constant>();
                    n->null = true;
                    n->type = e.types[k];
                    targets[k].e = std::move(n);
                }
            }
            std::vector<const bound::expr*> mine, above;
            for (const bound::expr* p : all)
            {
                bound::expr_ptr x = substitute(*p, rte, &targets, 0);
                if (!x)
                {
                    above.push_back(p);
                    continue;
                }
                mine.push_back(x.get());
                m_owned.push_back(std::move(x));
            }
            const int was_rowid = m_rowid_rte;
            if (m_rowid_rte == static_cast<int>(rte))
                m_rowid_rte = c;
            const bool ok = relation_access(q, c, mine, outer, out);
            m_rowid_rte = was_rowid;
            if (!ok)
                return false;
            if (!above.empty())
            {
                for (size_t k = 0; k < e.types.size(); ++k)
                    if (k < map.size() && map[k] >= 0)
                        out.l.cols[{rte, static_cast<uint16_t>(k + 1)}] = out.l.cols.at({c, static_cast<uint16_t>(map[k] + 1)});
                auto f = make<filter_node>();
                if (!compile_all(above, out.l, f->predicate))
                    return false;
                f->out = out.n->out;
                f->rows = out.rows;
                f->children.push_back(std::move(out.n));
                out.n = std::move(f);
            }
        }
        for (size_t k = 0; k < e.types.size(); ++k)
            if (k < map.size() && map[k] >= 0)
                out.l.cols[{rte, static_cast<uint16_t>(k + 1)}] = out.l.cols.at({c, static_cast<uint16_t>(map[k] + 1)});
        if (const auto it = out.l.cols.find({c, 0}); it != out.l.cols.end())
            out.l.cols[{rte, 0}] = it->second;
        out.rtes.insert(rte);
        out.base_rte = -1;
        return true;
    }
    bool row_id = false;
    const size_t read = static_cast<size_t>(std::count(keep.begin(), keep.end(), true));
    size_t nth = 0;
    for (size_t i = 0; i < e.inh_children.size(); ++i)
    {
        if ((i < keep.size() && !keep[i]) || (one_leaf && static_cast<int>(i) != m_leaf))
            continue;
        const uint16_t c = e.inh_children[i];
        m_shown[{&q, c}] = read > 1 ? e.alias + "_" + std::to_string(++nth) : e.alias;
        const std::vector<int16_t>& map = e.inh_maps[i];
        // The parent's columns as the leaf's, NULL for one it lacks.
        std::vector<target_entry> targets(e.types.size());
        bool same = q.rtable[c].types.size() == e.types.size();
        for (size_t k = 0; k < e.types.size(); ++k)
        {
            if (k < map.size() && map[k] >= 0)
            {
                auto col = std::make_unique<bound::column>();
                col->rte = c;
                col->attno = static_cast<uint16_t>(map[k] + 1);
                col->type = q.rtable[c].types[static_cast<size_t>(map[k])];
                targets[k].e = std::move(col);
                same = same && map[k] == static_cast<int16_t>(k);
            }
            else
            {
                auto n = std::make_unique<bound::constant>();
                n->null = k + 1 != e.tableoid_attno;
                if (!n->null)
                    n->text = std::to_string(q.rtable[c].rel->id);
                n->type = e.types[k];
                targets[k].e = std::move(n);
                same = false;
            }
        }
        std::vector<const bound::expr*> mine;
        for (const bound::expr* p : all)
        {
            bound::expr_ptr x = substitute(*p, rte, &targets, 0);
            if (!x)
            {
                // What cannot be read as the leaf's (a sublink, a volatile call) is applied above the Append.
                if (first)
                    above.push_back(p);
                continue;
            }
            mine.push_back(x.get());
            m_owned.push_back(std::move(x));
        }
        first = false;
        rel_plan cp;
        // The change's own leaf gives its row id when it has no primary key.
        const int was_rowid = m_rowid_rte;
        if (m_rowid_rte == static_cast<int>(rte))
            m_rowid_rte = c;
        const bool ok = relation_access(q, c, mine, outer, cp);
        m_rowid_rte = was_rowid;
        if (!ok)
            return false;
        rows += cp.rows;
        const bool gives_row_id = cp.l.cols.count({c, 0}) > 0;
        bool in_order = same && cp.width == e.types.size() && !gives_row_id;
        for (size_t k = 0; in_order && k < e.types.size(); ++k)
        {
            const auto it = cp.l.cols.find({c, static_cast<uint16_t>(k + 1)});
            in_order = it != cp.l.cols.end() && it->second == k;
        }
        ap->leaf_of.push_back(static_cast<uint32_t>(i));
        if (in_order)
        {
            ap->children.push_back(std::move(cp.n));
            continue;
        }
        auto pr = make<project_node>();
        for (size_t k = 0; k < e.types.size(); ++k)
        {
            program pg;
            if (!compile(*targets[k].e, cp.l, pg))
                return false;
            pr->exprs.push_back(std::move(pg));
        }
        pr->out = e.types;
        if (gives_row_id)
        {
            bound::column id;
            id.rte = c;
            id.attno = 0;
            id.type = {types::int8, -1};
            program pg;
            if (!compile(id, cp.l, pg))
                return false;
            pr->exprs.push_back(std::move(pg));
            pr->out.push_back(id.type);
            row_id = true;
        }
        pr->rows = cp.rows;
        pr->children.push_back(std::move(cp.n));
        ap->children.push_back(std::move(pr));
    }
    ap->rows = rows;
    out.rows = rows;
    add_columns(out, rte, e.types);
    if (row_id)
    {
        ap->out.push_back({types::int8, -1});
        out.l.cols[{rte, 0}] = out.width;
        out.width = static_cast<uint16_t>(out.width + 1);
    }
    // One leaf left is read alone, as Postgres drops an Append of one.
    if (ap->children.size() == 1)
        out.n = std::move(ap->children[0]);
    else
        out.n = std::move(ap);
    if (!above.empty())
    {
        auto f = make<filter_node>();
        if (!compile_all(above, out.l, f->predicate))
            return false;
        f->out = out.n->out;
        f->rows = rows;
        f->children.push_back(std::move(out.n));
        out.n = std::move(f);
    }
    return true;
}

std::vector<const bound::expr*> planner::push_into(const query& sub, uint16_t rte, uint16_t shift,
                                                   std::vector<const bound::expr*>& preds)
{
    std::vector<const bound::expr*> pushed, kept;
    if (!pushdown_safe(sub))
        return pushed;
    for (const bound::expr* p : preds)
    {
        bound::expr_ptr c = substitute(*p, rte, &sub.targets, shift);
        // A condition on a set-returning function's column stays above it: below, it would run before the rows exist.
        std::vector<const bound::call*> srfs;
        bool nested = false;
        if (c)
            srfs_in(*c, srfs, nested);
        if (!c || !srfs.empty() || nested)
        {
            kept.push_back(p);
            continue;
        }
        pushed.push_back(c.get());
        m_owned.push_back(std::move(c));
    }
    preds.swap(kept);
    return pushed;
}

bool planner::semi_join(const query& q, const bound::expr& p, rel_plan& cur, const layout& outer, bool& done)
{
    done = false;
    const bound::expr* e = &p;
    bool negated = false;
    if (e->k == bound::kind::not_)
    {
        const auto& l = static_cast<const bound::list&>(*e);
        if (l.args.size() != 1)
            return true;
        e = l.args[0].get();
        negated = true;
    }
    if (e->k != bound::kind::sublink || !m_o.enable_hashjoin)
        return true;
    const auto& s = static_cast<const bound::sublink&>(*e);
    const bool in = s.t == bound::sublink::form::any;
    if (!(s.t == bound::sublink::form::exists || (in && s.op == "=")))
        return true;
    const query& sq = *s.sub;
    if (sq.cmd != query::command::select || sq.has_aggregates || !sq.group_by.empty() || sq.having ||
        sq.has_windows || sq.distinct || !sq.distinct_on.empty() || sq.limit || sq.offset || sq.set_op ||
        !sq.ctes.empty() || !sq.locks.empty() || sq.from.items.empty())
        return true;
    // Its conditions: those reading this level only as `inner = outer column` are the keys; any other read of a
    // level out keeps the subplan.
    std::vector<const bound::expr*> conds;
    conjuncts(sq.from.where.get(), conds);
    std::vector<std::pair<const bound::expr*, bound::expr_ptr>> corr;   // (inner side, the outer side at level 0)
    std::set<const bound::expr*> taken;
    for (const bound::expr* c : conds)
    {
        std::map<outer_key, type_ref> refs;
        outer_refs(*c, 1, refs);
        if (refs.empty())
            continue;
        if (c->k != bound::kind::call)
            return true;
        const auto& call = static_cast<const bound::call&>(*c);
        if (call.op != "=" || call.args.size() != 2)
            return true;
        bool found = false;
        for (int side = 0; side < 2 && !found; ++side)
        {
            const bound::expr& o = *call.args[static_cast<size_t>(side)];
            const bound::expr& i = *call.args[static_cast<size_t>(1 - side)];
            std::map<outer_key, type_ref> irefs, orefs;
            outer_refs(i, 1, irefs);
            outer_refs(o, 0, orefs);
            if (!irefs.empty() || orefs.empty() || o.type.oid != i.type.oid)
                continue;
            // The outer side reads only this level's columns, as Postgres' pull-up of x.c + 1 = y.c takes it.
            bool here_only = true;
            for (const auto& [k, t] : orefs)
                here_only = here_only && std::get<0>(k) == 1 && cur.rtes.count(std::get<1>(k));
            bound::expr_ptr here = here_only ? substitute(o, -1, nullptr, -1) : nullptr;
            if (!here)
                continue;
            corr.emplace_back(&i, std::move(here));
            taken.insert(c);
            found = true;
        }
        if (!found)
            return true;
    }
    // Nothing else in it may read a level out: its FROM's subqueries, functions and joins, and its target.
    std::map<outer_key, type_ref> all;
    outer_refs(sq, 1, all);
    std::map<outer_key, type_ref> by_keys;
    for (const bound::expr* c : taken)
        outer_refs(*c, 1, by_keys);
    for (const auto& [k, t] : all)
        if (!by_keys.count(k))
            return true;
    if (in)
    {
        size_t visible = 0;
        for (const target_entry& t : sq.targets)
            visible += !t.junk;
        if (visible != 1 || !s.test || !reads_only(*s.test, cur.rtes))
            return true;
    }
    if (corr.empty() && !in)
        return true;   // an EXISTS of nothing it reads here is one value, computed once as it is
    // The subquery's FROM, its own conditions on it.
    rel_plan inner;
    for (const bound::expr* c : taken)
        m_skip.insert(c);
    const bool planned = plan_from(sq, layout{}, inner);
    for (const bound::expr* c : taken)
        m_skip.erase(c);
    if (!planned)
        return false;
    // A probe per outer row by the subquery's key costs about three reads; a hash reads it whole once.
    if (cur.rows * 4 < cur.rows + inner.rows * 1.5 + 10)
        return true;
    auto h = make<hash_join_node>();
    h->type = negated ? join_type::anti : join_type::semi;
    h->null_aware = negated && in;
    const layout left_l = with_outer(cur.l, outer);
    const layout right_l = with_outer(inner.l, layout{});
    const target_entry* t = nullptr;
    if (in)
    {
        program pl, pr;
        for (const target_entry& x : sq.targets)
            if (!x.junk)
                t = &x;
        if (!compile(*s.test, left_l, pl) || !compile(*t->e, right_l, pr))
            return false;
        if (pl.type.oid != pr.type.oid)
            return true;
        h->left_keys.push_back(std::move(pl));
        h->right_keys.push_back(std::move(pr));
    }
    for (const auto& [i, o] : corr)
    {
        program pl, pr;
        if (!compile(*o, left_l, pl) || !compile(*i, right_l, pr))
            return false;
        h->left_keys.push_back(std::move(pl));
        h->right_keys.push_back(std::move(pr));
    }
    // Postgres' Hash Cond: each key pair with this level's side first, every column named by its relation.
    std::string cond;
    size_t keys = 0;
    m_qualify = true;
    const auto key = [&](const bound::expr& l, const bound::expr& r) {
        cond += (keys++ ? " AND " : "") + ("(" + deparse(l, q) + " = " + deparse(r, sq) + ")");
    };
    if (t)
        key(*s.test, *t->e);
    for (const auto& [i, o] : corr)
        key(*o, *i);
    m_qualify = false;
    if (keys)
        h->details.push_back("Hash Cond: " + (keys > 1 ? "(" + cond + ")" : cond));
    h->out = cur.n->out;
    h->rows = std::max(1.0, cur.rows * other_selectivity);
    h->width = cur.n->width;
    h->children.push_back(std::move(cur.n));
    h->children.push_back(std::move(inner.n));
    cur.rows = h->rows;
    cur.n = std::move(h);
    done = true;
    return true;
}

double planner::distinct_of(const query& q, const bound::column& c) const
{
    const range_entry& e = q.rtable[c.rte];
    if (c.levels_up || !e.rel || c.attno < 1)
        return 200;
    const relation_desc& r = *e.rel;
    const double rows = std::max(1.0, r.rows);
    if (const table_stats* s = m_o.bind ? m_o.bind->catalog->statistics(r.id) : nullptr; s && s->rows >= 0)
        return distinct_values(*s, static_cast<uint16_t>(c.attno - 1));
    // Without figures: a column that alone is a unique key has a value per row, any other one a tenth as many.
    for (const index_desc& x : r.indexes)
        if ((x.primary || x.unique) && x.columns.size() == 1 && x.columns[0] == static_cast<int16_t>(c.attno))
            return rows;
    return std::max(1.0, rows / 10);
}

bool planner::join_order(const query& q, std::vector<rel_plan>& items, const std::vector<const bound::expr*>& pending,
                         const layout& outer, const take_fn& take_preds, rel_plan& out)
{
    const size_t n = items.size();
    const unsigned full = (1u << n) - 1;
    // Each condition by the items it reads, with its selectivity: an equality of two items' columns keeps a row of
    // the larger per row of the smaller (a key's join), anything else Postgres' default share.
    struct link
    {
        unsigned mask;
        double sel;
    };
    std::vector<link> links;
    for (const bound::expr* p : pending)
    {
        std::set<uint16_t> used;
        bool opaque = false;
        rtes_of(*p, used, opaque);
        if (opaque)
            continue;
        unsigned m = 0;
        bool outside = false;
        for (const uint16_t u : used)
        {
            size_t at = n;
            for (size_t i = 0; i < n; ++i)
                if (items[i].rtes.count(u))
                    at = i;
            if (at == n)
                outside = true;
            else
                m |= 1u << at;
        }
        if (outside || std::popcount(m) < 2)
            continue;
        double sel = other_selectivity;
        if (p->k == bound::kind::call && std::popcount(m) == 2)
            if (const auto& c = static_cast<const bound::call&>(*p);
                c.op == "=" && c.args.size() == 2 && c.args[0]->k == bound::kind::column &&
                c.args[1]->k == bound::kind::column)
            {
                // eqjoinsel without the common values: one over the larger number of distinct values.
                const double a = distinct_of(q, static_cast<const bound::column&>(*c.args[0]));
                const double b = distinct_of(q, static_cast<const bound::column&>(*c.args[1]));
                sel = 1.0 / std::max({1.0, a, b});
            }
        links.push_back({m, sel});
    }
    std::vector<double> rows(full + 1, 1), cost(full + 1, INFINITY);
    std::vector<unsigned> split(full + 1, 0);
    for (unsigned m = 1; m <= full; ++m)
    {
        double r = 1;
        for (size_t i = 0; i < n; ++i)
            if (m & (1u << i))
                r *= std::max(1.0, items[i].rows);
        for (const link& l : links)
            if ((l.mask & ~m) == 0)
                r *= l.sel;
        rows[m] = std::max(1.0, r);
    }
    for (size_t i = 0; i < n; ++i)
        cost[1u << i] = std::max(1.0, items[i].rows);
    for (unsigned m = 1; m <= full; ++m)
    {
        if (std::popcount(m) < 2)
            continue;
        for (unsigned a = (m - 1) & m; a; a = (a - 1) & m)
        {
            const unsigned b = m ^ a;
            bool linked = false;
            for (const link& l : links)
                linked = linked || ((l.mask & ~m) == 0 && (l.mask & a) && (l.mask & b));
            double jc;
            if (!linked)
                jc = rows[a] * rows[b] + 10;
            else
            {
                jc = std::min(rows[a] + 1.5 * rows[b], rows[b] + 1.5 * rows[a]) + 10;
                // One relation on the inner side, read by its key for each outer row.
                if (std::popcount(b) == 1 && items[static_cast<size_t>(std::countr_zero(b))].base_rte >= 0)
                    jc = std::min(jc, rows[a] * (rows[m] / rows[a] + 3));
            }
            const double c = cost[a] + cost[b] + jc;
            if (c < cost[m])
            {
                cost[m] = c;
                split[m] = a;
            }
        }
    }
    std::function<bool(unsigned, rel_plan&)> build = [&](unsigned m, rel_plan& r) {
        if (std::popcount(m) == 1)
        {
            r = std::move(items[static_cast<size_t>(std::countr_zero(m))]);
            return true;
        }
        rel_plan l, rr;
        if (!build(split[m], l) || !build(m ^ split[m], rr))
            return false;
        std::set<uint16_t> joined = l.rtes;
        joined.insert(rr.rtes.begin(), rr.rtes.end());
        const auto here = take_preds(joined);
        if (!join(q, std::move(l), std::move(rr), range_entry::join_type::inner, here, outer, r))
            return false;
        // The joins above weigh their sides by the same rows the order was chosen by.
        r.rows = rows[m];
        r.n->rows = rows[m];
        return true;
    };
    return build(full, out);
}

bool planner::plan_from(const query& q, const layout& outer, rel_plan& cur, const std::vector<const bound::expr*>& extra)
{
    std::vector<const bound::expr*> pending;
    conjuncts(q.from.where.get(), pending);
    // A semi join's correlations are its keys, not conditions of the subquery's own FROM.
    std::erase_if(pending, [&](const bound::expr* p) { return m_skip.count(p) > 0; });
    pending.insert(pending.end(), extra.begin(), extra.end());
    null_tests(pending);
    // A condition that can never be true gates the whole FROM, as Postgres' One-Time Filter: no item reads one of
    // them, and the filter over the joined rows takes them all (compile_all makes it false).
    std::vector<const bound::expr*> gate;
    bool failed = false;
    if (std::any_of(pending.begin(), pending.end(), [&](const bound::expr* p) { return never(*p, true, outer, failed); }))
        gate.swap(pending);
    if (failed)
        return false;
    if (q.from.items.empty())
    {
        // No FROM: one row of no columns.
        auto v = make<values_node>();
        v->rows.emplace_back();
        v->node::rows = 1;
        cur.n = std::move(v);
        cur.rows = 1;
    }
    else
    {
        // A lateral item after the first reads the ones before it, so FROM's order is kept then.
        bool any_lateral = false;
        for (size_t i = 1; i < q.from.items.size(); ++i)
            any_lateral |= q.rtable[q.from.items[i]].lateral;
        std::vector<rel_plan> items;
        std::vector<uint16_t> lateral;
        for (size_t i = 0; i < q.from.items.size(); ++i)
        {
            const uint16_t rte = q.from.items[i];
            if (i > 0 && q.rtable[rte].lateral)
            {
                lateral.push_back(rte);
                continue;
            }
            rel_plan p;
            if (!from_item(q, rte, pending, outer, nullptr, p))
                return false;
            items.push_back(std::move(p));
        }
        const auto take_preds = [&](const std::set<uint16_t>& joined) {
            std::vector<const bound::expr*> here, later;
            for (const bound::expr* p : pending)
                (reads_only(*p, joined) ? here : later).push_back(p);
            pending.swap(later);
            return here;
        };
        if (!any_lateral && items.size() >= 3 && items.size() <= 8)
        {
            if (!join_order(q, items, pending, outer, take_preds, cur))
                return false;
        }
        else
        {
            // Greedy order: the smallest first, then each one a predicate links to what is joined.
            if (!any_lateral)
                std::stable_sort(items.begin(), items.end(),
                                 [](const rel_plan& a, const rel_plan& b) { return a.rows < b.rows; });
            cur = std::move(items.front());
            items.erase(items.begin());
            while (!items.empty())
            {
                size_t pick = 0;
                for (size_t i = 0; i < items.size() && !any_lateral; ++i)
                {
                    std::set<uint16_t> both = cur.rtes;
                    both.insert(items[i].rtes.begin(), items[i].rtes.end());
                    const bool linked = std::any_of(pending.begin(), pending.end(), [&](const bound::expr* p) {
                        return reads_only(*p, both) && !reads_only(*p, cur.rtes) && !reads_only(*p, items[i].rtes);
                    });
                    if (linked)
                    {
                        pick = i;
                        break;
                    }
                }
                rel_plan next = std::move(items[pick]);
                items.erase(items.begin() + static_cast<ptrdiff_t>(pick));
                std::set<uint16_t> joined = cur.rtes;
                joined.insert(next.rtes.begin(), next.rtes.end());
                const auto here = take_preds(joined);
                rel_plan j;
                if (!join(q, std::move(cur), std::move(next), range_entry::join_type::inner, here, outer, j))
                    return false;
                cur = std::move(j);
            }
        }
        for (const uint16_t rte : lateral)
        {
            rel_plan p;
            if (!from_item(q, rte, pending, outer, &cur, p))
                return false;
            std::set<uint16_t> joined = cur.rtes;
            joined.insert(p.rtes.begin(), p.rtes.end());
            const auto here = take_preds(joined);
            rel_plan j;
            if (!join(q, std::move(cur), std::move(p), range_entry::join_type::inner, here, outer, j))
                return false;
            cur = std::move(j);
        }
    }
    // [NOT] EXISTS and [NOT] IN over a plain subquery: a semi or anti join where hashing it beats a probe per row.
    for (auto it = pending.begin(); it != pending.end();)
    {
        bool joined = false;
        if (!semi_join(q, **it, cur, outer, joined))
            return false;
        it = joined ? pending.erase(it) : std::next(it);
    }
    pending.insert(pending.end(), gate.begin(), gate.end());
    // What no item took (constant conditions, sublinks) filters the joined rows.
    if (!pending.empty())
    {
        auto f = make<filter_node>();
        if (!compile_all(pending, with_outer(cur.l, outer), f->predicate))
            return false;
        filter_detail(*f, "Filter", pending, q);
        f->out = cur.n->out;
        f->width = cur.n->width;
        cur.rows = times_other(cur.rows, pending.size());
        f->rows = cur.rows;
        f->children.push_back(std::move(cur.n));
        cur.n = std::move(f);
    }
    // FOR UPDATE/SHARE: each locked relation's rows by their key, the newer row tested against WHERE again.
    if (!q.locks.empty())
    {
        auto lk = make<lock_rows_node>();
        for (const auto& l : q.locks)
        {
            const range_entry& e = q.rtable[l.rte];
            if (e.t != range_entry::type::relation)
                continue;
            const relation_desc& r = *e.rel;
            const index_desc* pk = r.primary();
            if (!pk)
                return fail("0A000", "FOR UPDATE on a table without a primary key is not supported yet");
            lock_rows_node::target tg;
            tg.tree = r.tree;
            for (const int16_t a : pk->columns)
            {
                m_reads.note(0, l.rte, static_cast<uint16_t>(a));
                tg.key_columns.push_back(cur.l.cols.at({l.rte, static_cast<uint16_t>(a)}));
                tg.key_types.push_back(r.columns[static_cast<size_t>(a - 1)].type);
            }
            for (size_t i = 0; i < r.columns.size(); ++i)
            {
                tg.row_columns.push_back(cur.l.cols.at({l.rte, static_cast<uint16_t>(i + 1)}));
                tg.table_columns.push_back(r.columns[i].type);
            }
            tg.missing = missing_values_of(r);
            lk->targets.push_back(std::move(tg));
            lk->mode = l.strength == ast::locking::strength::update          ? row_mode::update
                       : l.strength == ast::locking::strength::no_key_update ? row_mode::no_key_update
                       : l.strength == ast::locking::strength::share         ? row_mode::share
                                                                             : row_mode::key_share;
            lk->wait = l.wait == ast::locking::wait::nowait        ? lock_wait::nowait
                       : l.wait == ast::locking::wait::skip_locked ? lock_wait::skip
                                                                   : lock_wait::block;
        }
        if (q.from.where)
        {
            program p;
            if (!compile(*q.from.where, with_outer(cur.l, outer), p))
                return false;
            lk->recheck = std::move(p);
        }
        lk->out = cur.n->out;
        lk->rows = cur.rows;
        lk->width = cur.n->width;
        lk->children.push_back(std::move(cur.n));
        cur.n = std::move(lk);
        // The rows keep their order, so ORDER BY over an index needs no sort above, as in Postgres (where a newer
        // row under READ COMMITTED may then come out of order).
    }
    return true;
}

bool planner::limit(const query& q, const layout& outer, node_ptr& n)
{
    if (!q.limit && !q.offset)
        return true;
    auto lim = make<limit_node>();
    if (q.limit)
    {
        program c;
        if (!compile(*q.limit, outer, c))
            return false;
        lim->count = std::move(c);
    }
    if (q.offset)
    {
        program c;
        if (!compile(*q.offset, outer, c))
            return false;
        lim->offset = std::move(c);
    }
    lim->with_ties = q.with_ties;
    if (q.with_ties)
        for (const order_key& k : q.order_by)
        {
            sort_key sk;
            sk.expr = column_program(k.target, n->out[k.target]);
            sk.desc = k.desc;
            sk.nulls_first = k.nulls_first;
            lim->ties_on.push_back(std::move(sk));
        }
    lim->out = n->out;
    lim->width = n->width;
    lim->rows = n->rows;
    // A constant count, also under the cast to bigint the binder puts over LIMIT 1; -1 for any other.
    const auto count = [](const bound::expr* x) -> int64_t {
        if (!x)
            return 0;
        while (x->k == bound::kind::cast && static_cast<const bound::cast&>(*x).arg &&
               integer_family(x->type.oid) && integer_family(static_cast<const bound::cast&>(*x).arg->type.oid))
            x = static_cast<const bound::cast&>(*x).arg.get();
        if (x->k != bound::kind::constant || static_cast<const bound::constant&>(*x).null)
            return -1;
        return std::strtoll(static_cast<const bound::constant&>(*x).text.c_str(), nullptr, 10);
    };
    if (const int64_t l = count(q.limit.get()); q.limit && l >= 0)
        lim->rows = std::min(lim->rows, static_cast<double>(l));
    // FOR UPDATE under a constant LIMIT locks only the rows the limit takes, and the scan below hands them up at once.
    node* below = n.get();
    if (below->kind == node_kind::project && !below->children.empty())
        below = below->children[0].get();
    if (const int64_t l = count(q.limit.get()), o = count(q.offset.get()); !q.with_ties && l > 0 && o >= 0)
    {
        const auto take = static_cast<uint64_t>(l + o);
        if (below->kind == node_kind::lock_rows)
        {
            static_cast<lock_rows_node*>(below)->budget = take;
            below = below->children.empty() ? below : below->children[0].get();
        }
        const auto at = static_cast<uint32_t>(std::min<uint64_t>(take, batch_rows));
        if (below->kind == node_kind::scan)
            static_cast<scan_node*>(below)->yield_at = at;
        else if (below->kind == node_kind::index_scan)
            static_cast<index_scan_node*>(below)->yield_at = at;
        else if (below->kind == node_kind::vector_scan)
            static_cast<vector_scan_node*>(below)->yield_at = at;
    }
    lim->children.push_back(std::move(n));
    n = std::move(lim);
    return true;
}

void planner::mark_unread(plan& p) const
{
    const auto mark = [&](const node& n, const std::vector<uint16_t>& columns, std::vector<bool>& unread) {
        const auto it = m_scan_levels.find(&n);
        if (it == m_scan_levels.end())
            return;
        const auto [level, rte] = it->second;
        // A partition's columns are read under its table's range entry: per leaf column, the table's it holds.
        const query& q = *static_cast<const query*>(level);
        const range_entry& e = q.rtable[rte];
        const std::vector<int16_t>* map = nullptr;
        if (e.inh_parent >= 0)
        {
            const range_entry& up = q.rtable[static_cast<size_t>(e.inh_parent)];
            for (size_t j = 0; j < up.inh_children.size(); ++j)
                if (up.inh_children[j] == rte)
                    map = &up.inh_maps[j];
        }
        const auto read = [&](uint16_t r, uint16_t attno) {
            return m_reads.read.count({level, r, attno}) || m_reads.read_outer.count({r, attno});
        };
        unread.assign(columns.size(), false);
        for (size_t i = 0; i < columns.size(); ++i)
        {
            if (columns[i] == hidden_row_id)
                continue;
            const auto attno = static_cast<uint16_t>(columns[i] + 1);
            bool r = read(rte, attno);
            for (size_t k = 0; map && !r && k < map->size(); ++k)
                if ((*map)[k] == static_cast<int16_t>(columns[i]))
                    r = read(static_cast<uint16_t>(e.inh_parent), static_cast<uint16_t>(k + 1));
            unread[i] = !r;
        }
    };
    // What reads only columns the entry holds reads the entry alone, as Postgres' Index Only Scan.
    const auto covering = [&](index_scan_node& s) {
        const auto at = m_entry_attnos.find(&s);
        if (at == m_entry_attnos.end() || s.unread.size() != s.columns.size())
            return;
        const auto& [entry, own] = at->second;
        std::vector<uint16_t> from(s.columns.size());
        bool key_only = true;
        for (size_t i = 0; i < s.columns.size(); ++i)
        {
            const uint16_t c = s.columns[i];
            if (c == hidden_row_id || s.unread[i])
            {
                from[i] = c == hidden_row_id ? c : absent_column;
                key_only = key_only && c != hidden_row_id;
                continue;
            }
            const auto e = std::find(entry.begin(), entry.end(), static_cast<int16_t>(c + 1));
            if (e == entry.end())
                return;
            const auto k = static_cast<size_t>(e - entry.begin());
            if (c >= s.table_columns.size() || s.index_columns[k].oid != s.table_columns[c].oid)
                return;
            from[i] = static_cast<uint16_t>(k);
            key_only = key_only && k < own;
        }
        s.columns = std::move(from);
        s.index_only = true;
        s.key_only = key_only;
    };
    const std::function<void(node&)> walk = [&](node& n) {
        if (n.kind == node_kind::scan)
        {
            auto& s = static_cast<scan_node&>(n);
            mark(s, s.columns, s.unread);
        }
        else if (n.kind == node_kind::index_scan)
        {
            auto& s = static_cast<index_scan_node&>(n);
            mark(s, s.columns, s.unread);
            covering(s);
        }
        else if (n.kind == node_kind::hash_join)
            if (const auto it = m_join_cols.find(&n); it != m_join_cols.end())
            {
                auto& h = static_cast<hash_join_node&>(n);
                const auto& [level, cols] = it->second;
                h.unread.assign(cols.size(), false);
                for (size_t i = 0; i < cols.size(); ++i)
                    if (const auto [rte, attno] = cols[i]; rte != UINT16_MAX && attno > 0)
                        h.unread[i] = !m_reads.read.count({level, rte, attno}) && !m_reads.read_outer.count({rte, attno});
            }
        for (const node_ptr& c : n.children)
            if (c)
                walk(*c);
    };
    if (p.root)
        walk(*p.root);
    for (const node_ptr& s : p.subplans)
        if (s)
            walk(*s);
}

bool planner::plan_query(const query& q, const layout& outer, node_ptr& out, double& rows,
                         const std::vector<const bound::expr*>& extra)
{
    if (q.routine && m_routine_frame != &q)
        return plan_routine(q, outer, out, rows);
    m_reads.levels.push_back(&q);
    const bool ok = plan_query_at(q, outer, out, rows, extra);
    m_reads.levels.pop_back();
    return ok;
}

bool planner::plan_query_at(const query& q, const layout& outer, node_ptr& out, double& rows,
                            const std::vector<const bound::expr*>& extra)
{
    if (q.set_op)
    {
        // Each side alone, then appended (UNION ALL) or combined; ORDER BY and LIMIT over the result's columns.
        node_ptr l, r;
        double lr = 0, rr = 0;
        if (!plan_query(*q.set_left, outer, l, lr) || !plan_query(*q.set_right, outer, r, rr))
            return false;
        node_ptr n;
        const bool union_ = *q.set_op == ast::select_stmt::set_op::union_;
        if (union_ && q.set_all)
            n = make<append_node>();
        else
        {
            auto s = make<set_op_node>();
            s->op = union_ ? set_op_node::op_kind::union_
                    : *q.set_op == ast::select_stmt::set_op::intersect ? set_op_node::op_kind::intersect
                                                                       : set_op_node::op_kind::except;
            s->all = q.set_all;
            n = std::move(s);
        }
        for (const target_entry& t : q.targets)
            if (!t.junk)
                n->out.push_back(t.e->type);
        n->rows = union_ ? lr + rr : std::max(lr, rr);
        n->width = width_of(n->out);
        n->children.push_back(std::move(l));
        n->children.push_back(std::move(r));
        if (!q.order_by.empty())
        {
            // The set's targets are its output columns, by place.
            auto s = make<sort_node>(node_kind::sort);
            for (const order_key& k : q.order_by)
            {
                sort_key sk;
                sk.expr = column_program(k.target, n->out[k.target]);
                sk.desc = k.desc;
                sk.nulls_first = k.nulls_first;
                s->keys.push_back(std::move(sk));
            }
            s->out = n->out;
            s->rows = n->rows;
            s->width = n->width;
            s->children.push_back(std::move(n));
            n = std::move(s);
        }
        if (!limit(q, outer, n))
            return false;
        rows = n->rows;
        out = std::move(n);
        return true;
    }
    rel_plan cur;
    // A HAVING that can never be true is Postgres' One-Time Filter over the whole query: no row is read.
    std::vector<const bound::expr*> conds = extra;
    if (q.having)
    {
        bool failed = false;
        static const std::unique_ptr<bound::constant> no = [] {
            auto c = std::make_unique<bound::constant>();
            c->type = {types::bool_, -1};
            c->text = "false";
            return c;
        }();
        if (never(*q.having, true, outer, failed))
            conds.push_back(no.get());
        if (failed)
            return false;
    }
    if (!plan_from(q, outer, cur, conds))
        return false;
    return finish(q, std::move(cur), outer, out, rows);
}

bool planner::project_set(const std::vector<const bound::call*>& srfs, rel_plan& cur, layout& l)
{
    auto pr = make<project_node>();
    const auto in = static_cast<uint16_t>(cur.n->out.size());
    for (uint16_t i = 0; i < in; ++i)
    {
        pr->exprs.push_back(column_program(i, cur.n->out[i]));
        pr->out.push_back(cur.n->out[i]);
    }
    auto z = make<zip_node>();
    z->project_set = true;
    for (const bound::call* c : srfs)
    {
        auto f = make<function_scan_node>();
        f->func = c->func;
        for (const auto& a : c->args)
        {
            program p;
            if (!compile(*a, l, p))
                return false;
            const auto col = static_cast<uint16_t>(pr->out.size());
            f->args.push_back(outer_program(col, p.type));
            pr->out.push_back(p.type);
            pr->exprs.push_back(std::move(p));
        }
        if (!call_domains(*c, l, *f))
            return false;
        f->rows = default_rows;
        f->label = " on " + std::string(c->func->name);
        z->out.push_back(c->type);
        if (c->out_column < 0 && c->func->out_columns.size() < 2)
        {
            f->out = {c->type};
            z->children.push_back(std::move(f));
            continue;
        }
        // (srf(...)).col: a projection of the function's rows keeps that column; the whole call makes a record of them.
        for (size_t k = 0; k < c->func->out_columns.size(); ++k)
            f->out.push_back(bound::srf_column_type(*c, k));
        f->width = width_of(f->out);
        auto one = make<project_node>();
        if (c->out_column < 0)
            one->exprs.push_back(record_program(f->out, c->func->out_columns, c->type));
        else
            one->exprs.push_back(column_program(static_cast<uint16_t>(c->out_column), c->type));
        one->out = {c->type};
        one->rows = f->rows;
        one->width = width_of(one->out);
        one->children.push_back(std::move(f));
        z->children.push_back(std::move(one));
    }
    pr->rows = cur.rows;
    pr->width = width_of(pr->out);
    pr->children.push_back(std::move(cur.n));
    z->rows = default_rows / 100;
    z->width = width_of(z->out);
    auto nl = make<nested_loop_node>();
    nl->out = pr->out;
    const auto first = static_cast<uint16_t>(nl->out.size());
    nl->out.insert(nl->out.end(), z->out.begin(), z->out.end());
    nl->rows = cur.rows * z->rows;
    nl->width = width_of(nl->out);
    nl->children.push_back(std::move(pr));
    nl->children.push_back(std::move(z));
    cur.rows = nl->rows;
    cur.n = std::move(nl);
    for (size_t k = 0; k < srfs.size(); ++k)
        l.computed.emplace_back(srfs[k], static_cast<uint16_t>(first + k));
    return true;
}

// ORDER BY <the indexed column or expression> <its class's distance operator> <a value fixed for the scan>, ascending,
// over a table read alone: an hnsw index of that class gives its rows nearest first, as pgvector's amcanorderbyop
// lets Postgres plan it (with LIMIT, or with enable_seqscan off).  The value may stand on either side.
bool planner::vector_order(const query& q, rel_plan& cur, const layout& outer)
{
    if (q.order_by.size() != 1 || q.has_aggregates || !q.group_by.empty() || q.has_windows || q.distinct ||
        !q.distinct_on.empty() || !m_o.enable_indexscan || (!q.limit && m_o.enable_seqscan))
        return false;
    if (!cur.n || cur.n->kind != node_kind::scan || cur.base_rte < 0)
        return false;
    auto& s = static_cast<scan_node&>(*cur.n);
    if (s.range.lower || s.range.upper || s.point || s.remote)
        return false;
    const order_key& k = q.order_by[0];
    if (k.desc || k.nulls_first)
        return false;
    const bound::expr& e = *q.targets[k.target].e;
    if (e.k != bound::kind::call)
        return false;
    const auto& c = static_cast<const bound::call&>(e);
    if (c.args.size() != 2 || !c.args[0] || !c.args[1])
        return false;
    const auto rte = static_cast<uint16_t>(cur.base_rte);
    const relation_desc& r = *q.rtable[rte].rel;
    // A GiST index's point_ops or box_ops part, its column on one side and a point on the other; or a part of a class
    // in Lua whose ordering operator it is, over two values of its type.
    const std::string& op = c.op.empty() ? c.user_op : c.op;
    if (!op.empty())
        for (const index_desc& x : r.indexes)
        {
            if (x.method != "gist" || !x.valid || x.where_sql)
                continue;
            for (size_t k = 0; k < x.columns.size(); ++k)
            {
                if (x.columns[k] <= 0)
                    continue;
                const type_oid t = r.columns[static_cast<size_t>(x.columns[k] - 1)].type.oid;
                gin::opclass cls{};
                std::string state, msg;
                if (!gist::class_for(k < x.opclass.size() ? x.opclass[k] : std::string(), t, std::string(), true, cls,
                                     state, msg))
                    continue;
                const auto lua = cls == gin::opclass::lua_ops ? gist_tree::class_of(t) : nullptr;
                if (lua ? !lua->distance || !lua->strategy(op, true) : !gist::knn_serves(cls) || op != "<->")
                    continue;
                for (size_t side = 0; side < (c.op.empty() ? 1u : 2u); ++side)
                {
                    const bound::expr& col = *c.args[side];
                    const bound::expr& val = *c.args[1 - side];
                    const auto* cc = col.k == bound::kind::column ? static_cast<const bound::column*>(&col) : nullptr;
                    if (!cc || cc->levels_up != 0 || cc->rte != rte || x.columns[k] != static_cast<int16_t>(cc->attno) ||
                        val.type.oid != (lua ? t : types::point))
                        continue;
                    std::set<uint16_t> used;
                    bool opaque = false;
                    rtes_of(val, used, opaque);
                    if (opaque || std::any_of(used.begin(), used.end(), [&](uint16_t u) { return !outer_has(outer, u); }))
                        continue;
                    auto v = make<vector_scan_node>();
                    if (!compile(val, outer, v->query) || !compile(e, with_outer(cur.l, outer), v->order))
                        return false;
                    v->gist = true;
                    v->gist_cls = cls;
                    v->part = static_cast<uint8_t>(k);
                    v->column = static_cast<uint16_t>(x.columns[k] - 1);
                    v->index = x.tree;
                    v->table = s.tree;
                    v->table_columns = s.table_columns;
                    v->missing = s.missing;
                    v->columns = s.columns;
                    v->filter = std::move(s.filter);
                    v->out = s.out;
                    v->rows = s.rows;
                    v->width = s.width;
                    v->label = " using " + x.name + s.label;
                    v->details.push_back("Order By: (" + deparse(col, q) + " " + op + " " + deparse(val, q) + ")");
                    v->details.insert(v->details.end(), s.details.begin(), s.details.end());
                    forget(&s);
                    cur.n = std::move(v);
                    cur.reverse = nullptr;
                    cur.order.clear();
                    return true;
                }
            }
        }
    for (const index_desc& x : r.indexes)
    {
        if (x.method != "hnsw" || !x.valid || x.where_sql || x.columns.size() != 1)
            continue;
        type_oid t = 0;
        bound::expr_ptr b;
        if (x.columns[0] > 0)
            t = r.columns[static_cast<size_t>(x.columns[0] - 1)].type.oid;
        else if (!x.exprs.empty() && bind_text(x.exprs[0], r, std::nullopt, b))
        {
            move_to_rte(*b, rte);
            t = b->type.oid;
        }
        else
            continue;
        vec::opclass cls{};
        db_error ce;
        if (!vec::opclass_for("hnsw", x.opclass.empty() ? std::string() : x.opclass[0], t, format_type(t, -1), cls, ce) ||
            c.op != vec::operator_of(cls.m))
            continue;
        for (size_t side = 0; side < 2; ++side)
        {
            const bound::expr& col = *c.args[side];
            const bound::expr& val = *c.args[1 - side];
            const auto* cc = col.k == bound::kind::column ? static_cast<const bound::column*>(&col) : nullptr;
            const bool part = cc ? cc->levels_up == 0 && cc->rte == rte && x.columns[0] == static_cast<int16_t>(cc->attno)
                                 : b && same(col, *b);
            if (!part || col.type.oid != cls.type || val.type.oid != cls.type)
                continue;
            std::set<uint16_t> used;
            bool opaque = false;
            rtes_of(val, used, opaque);
            if (opaque || std::any_of(used.begin(), used.end(), [&](uint16_t u) { return !outer_has(outer, u); }))
                continue;
            auto v = make<vector_scan_node>();
            if (!compile(val, outer, v->query) || !compile(e, with_outer(cur.l, outer), v->order))
                return false;
            v->index = x.tree;
            v->table = s.tree;
            v->table_columns = s.table_columns;
            v->missing = s.missing;
            v->columns = s.columns;
            v->cls = cls;
            v->options = x.options;
            v->filter = std::move(s.filter);
            v->out = s.out;
            v->rows = s.rows;
            v->width = s.width;
            v->label = " using " + x.name + s.label;
            // Postgres shows the index's side first, as the operator's commutator puts it.
            v->details.push_back("Order By: (" + deparse(col, q) + " " + c.op + " " + deparse(val, q) + ")");
            v->details.insert(v->details.end(), s.details.begin(), s.details.end());
            forget(&s);
            cur.n = std::move(v);
            cur.reverse = nullptr;
            cur.order.clear();
            return true;
        }
    }
    return false;
}

bool planner::finish(const query& q, rel_plan cur, const layout& outer, node_ptr& out, double& rows)
{
    layout l = with_outer(cur.l, outer);
    bool sorted_by_scan = vector_order(q, cur, outer);
    // ORDER BY a scan's own key order needs no sort: the rows come so, or reversed.
    if (!q.order_by.empty() && cur.reverse && !q.has_aggregates && q.group_by.empty() && !q.has_windows &&
        !q.distinct && cur.order.size() >= q.order_by.size())
    {
        bool same_dir = true, all_reversed = true;
        for (size_t i = 0; i < q.order_by.size(); ++i)
        {
            const order_key& k = q.order_by[i];
            const bound::expr& e = *q.targets[k.target].e;
            const auto& [rte, attno, desc] = cur.order[i];
            const auto* c = e.k == bound::kind::column ? static_cast<const bound::column*>(&e) : nullptr;
            // The scan's order is its column's collation's: ORDER BY x COLLATE another one sorts.
            const bool is_col = c && c->levels_up == 0 && c->rte == rte && c->attno == attno &&
                                attno <= q.rtable[rte].types.size() &&
                                same_collation(c->type.coll, q.rtable[rte].types[attno - 1u].coll);
            // A descending column's key puts its NULLs first, as DESC's default does.
            same_dir &= is_col && k.desc == desc && k.nulls_first == desc;
            all_reversed &= is_col && k.desc != desc && k.nulls_first == !desc;
        }
        if (same_dir || all_reversed)
        {
            *cur.reverse = !same_dir;
            sorted_by_scan = true;
        }
    }
    // Aggregation: the group keys, then the aggregates; above it they are computed columns.
    if (q.has_aggregates || !q.group_by.empty())
    {
        auto a = make<aggregate_node>(node_kind::hash_agg);
        layout above;
        above.outer = outer.outer;
        uint16_t col = 0;
        for (const uint16_t g : q.group_by)
        {
            program p;
            if (!compile(*q.targets[g].e, l, p))
                return false;
            a->out.push_back(p.type);
            a->keys.push_back(std::move(p));
            above.computed.emplace_back(q.targets[g].e.get(), col++);
        }
        if (!q.group_by.empty() && q.grouping_sets.empty())
        {
            std::string line = "Group Key: ";
            for (size_t i = 0; i < q.group_by.size(); ++i)
                line += (i ? ", " : "") + deparse(*q.targets[q.group_by[i]].e, q);
            a->details.push_back(std::move(line));
        }
        // Grouping sets: each row joins a group of every set, the keys a set leaves out NULL; the set's number and
        // each GROUPING() of it follow the keys as further keys (the number keeps a set written twice apart).
        std::vector<const bound::list*> groupings;
        for (const target_entry& t : q.targets)
            groupings_in(*t.e, groupings);
        if (q.having)
            groupings_in(*q.having, groupings);
        for (const auto& [id, twin] : q.outer_owned)
            if (twin->k == bound::kind::grouping)
                groupings.push_back(static_cast<const bound::list*>(twin.get()));
        if (!q.grouping_sets.empty() || !groupings.empty())
        {
            std::vector<std::vector<uint16_t>> sets = q.grouping_sets;
            if (sets.empty())
                sets.push_back(q.group_by);
            const auto key_of = [&](uint16_t target) {
                return static_cast<uint16_t>(std::find(q.group_by.begin(), q.group_by.end(), target) - q.group_by.begin());
            };
            a->set_keys.resize(sets.size());
            for (size_t s = 0; s < sets.size(); ++s)
            {
                std::vector<uint16_t> keys;
                for (const uint16_t t : sets[s])
                    keys.push_back(key_of(t));
                a->grouping_sets.push_back(std::move(keys));
                a->set_keys[s].push_back(static_cast<int32_t>(s));
                for (const bound::list* g : groupings)
                {
                    int32_t bits = 0;
                    for (const auto& x : g->args)
                    {
                        bits <<= 1;
                        if (std::none_of(sets[s].begin(), sets[s].end(),
                                         [&](uint16_t t) { return same(*x, *q.targets[t].e); }))
                            bits |= 1;
                    }
                    a->set_keys[s].push_back(bits);
                }
            }
            for (size_t k = 0; k <= groupings.size(); ++k)
            {
                a->out.push_back(type_ref{types::int4, -1});
                if (k)
                    above.computed.emplace_back(groupings[k - 1], static_cast<uint16_t>(col));
                ++col;
            }
            if (!q.grouping_sets.empty())
                for (size_t s = 0; s < sets.size(); ++s)
                {
                    // Postgres' hashed form: a Hash Key a set, the empty set a Group Key of its own.
                    std::string line = sets[s].empty() ? "Group Key: ()" : "Hash Key: ";
                    for (size_t i = 0; i < sets[s].size(); ++i)
                        line += (i ? ", " : "") + deparse(*q.targets[sets[s][i]].e, q);
                    a->details.push_back(std::move(line));
                }
        }
        std::vector<bound::expr_ptr> copies;
        std::vector<const bound::aggregate*> read;
        if (!aggregates_read(q, l, copies, read))
            return false;
        for (const bound::aggregate* ag : q.aggregates)
        {
            // One that folding took out of every target and HAVING is not computed, so its arguments raise nothing.
            if (std::none_of(read.begin(), read.end(), [&](const bound::aggregate* r) { return same(*r, *ag); }))
                continue;
            agg_call c;
            c.func = ag->func;
            c.distinct = ag->distinct;
            c.result = ag->type;
            for (const auto& x : ag->args)
            {
                program p;
                if (!compile(*x, l, p))
                    return false;
                c.args.push_back(std::move(p));
            }
            if (ag->filter)
            {
                program p;
                if (!compile(*ag->filter, l, p))
                    return false;
                c.filter = std::move(p);
            }
            for (const auto& [x, desc] : ag->order)
            {
                program p;
                if (!compile(*x, l, p))
                    return false;
                c.order.push_back(std::move(p));
                c.order_desc.push_back(desc);
                c.order_nulls_first.push_back(c.order_nulls_first.size() < ag->order_nulls_first.size()
                                                  ? ag->order_nulls_first[c.order_nulls_first.size()]
                                                  : desc);
            }
            a->out.push_back(ag->type);
            a->aggs.push_back(std::move(c));
            above.computed.emplace_back(ag, col++);
        }
        // Groups as Postgres estimates them: the product of the key columns' distinct values up to the input's rows; a
        // key that is no plain column counts a tenth of the rows.
        double groups = 1;
        a->groups_counted = !q.group_by.empty() && a->grouping_sets.empty();
        for (const uint16_t g : q.group_by)
        {
            const bound::expr& x = *q.targets[g].e;
            a->groups_counted = a->groups_counted && x.k == bound::kind::column;
            groups *= x.k == bound::kind::column ? distinct_of(q, static_cast<const bound::column&>(x))
                                                 : std::max(1.0, cur.rows / 10);
        }
        groups = std::clamp(groups, 1.0, std::max(1.0, cur.rows));
        a->rows = q.group_by.empty() ? 1 : groups * static_cast<double>(std::max<size_t>(1, a->grouping_sets.size()));
        a->width = width_of(a->out);
        a->children.push_back(std::move(cur.n));
        cur.rows = a->rows;
        cur.n = std::move(a);
        // What a sublink reads of this level's aggregates and GROUPINGs: their columns, under their outer_id.
        for (const auto& [id, twin] : q.outer_owned)
            for (const auto& [x, c] : above.computed)
                if (x == twin.get())
                    above.cols[{bound::outer_column, id}] = c;
        l = std::move(above);
        if (q.having)
        {
            auto f = make<filter_node>();
            if (!compile_all({q.having.get()}, l, f->predicate))
                return false;
            f->details.push_back("Filter: " + deparse(*q.having, q));
            f->out = cur.n->out;
            f->width = cur.n->width;
            cur.rows = times_other(cur.rows, 1);
            f->rows = cur.rows;
            f->children.push_back(std::move(cur.n));
            cur.n = std::move(f);
        }
    }
    // Windows: one node per window clause, its rows sorted by partition and order first.
    if (q.has_windows)
    {
        std::vector<const bound::window*> calls;
        for (const target_entry& t : q.targets)
            windows_in(*t.e, calls);
        for (size_t w = 0; w < q.windows.size(); ++w)
        {
            const window_clause& wc = q.windows[w];
            auto s = make<sort_node>(node_kind::sort);
            window_spec spec;
            for (const uint16_t pt : wc.partition)
            {
                sort_key sk;
                program p;
                if (!compile(*q.targets[pt].e, l, sk.expr) || !compile(*q.targets[pt].e, l, p))
                    return false;
                spec.partition.push_back(std::move(p));
                s->keys.push_back(std::move(sk));
            }
            for (const order_key& k : wc.order)
            {
                sort_key sk, sk2;
                if (!compile(*q.targets[k.target].e, l, sk.expr) || !compile(*q.targets[k.target].e, l, sk2.expr))
                    return false;
                sk.desc = sk2.desc = k.desc;
                sk.nulls_first = sk2.nulls_first = k.nulls_first;
                s->keys.push_back(std::move(sk));
                spec.order.push_back(std::move(sk2));
            }
            spec.frame_mode = wc.mode == ast::window_def::frame::rows     ? window_spec::mode::rows
                              : wc.mode == ast::window_def::frame::groups ? window_spec::mode::groups
                                                                           : window_spec::mode::range;
            // ast::frame_bound::type and frame_edge::kind name the same five edges in the same order.
            spec.start.k = static_cast<frame_edge::kind>(wc.start);
            spec.end.k = static_cast<frame_edge::kind>(wc.end);
            spec.excl = wc.excl == ast::window_def::exclude::current_row ? window_spec::exclude::current_row
                        : wc.excl == ast::window_def::exclude::group     ? window_spec::exclude::group
                        : wc.excl == ast::window_def::exclude::ties      ? window_spec::exclude::ties
                                                                         : window_spec::exclude::none;
            if (wc.start_offset)
            {
                program p;
                if (!compile(*wc.start_offset, outer, p))
                    return false;
                spec.start.offset = std::move(p);
            }
            if (wc.end_offset)
            {
                program p;
                if (!compile(*wc.end_offset, outer, p))
                    return false;
                spec.end.offset = std::move(p);
            }
            auto wn = make<window_node>();
            wn->windows.push_back(std::move(spec));
            wn->out = cur.n->out;
            auto col = static_cast<uint16_t>(wn->out.size());
            layout above = l;
            for (const bound::window* c : calls)
            {
                if (c->clause != w)
                    continue;
                window_call call;
                call.func = c->func;
                call.result = c->type;
                call.nulls = c->nulls;
                for (const auto& x : c->args)
                {
                    program p;
                    if (!compile(*x, l, p))
                        return false;
                    call.args.push_back(std::move(p));
                }
                if (c->filter)
                {
                    program p;
                    if (!compile(*c->filter, l, p))
                        return false;
                    call.filter = std::move(p);
                }
                wn->calls.push_back(std::move(call));
                wn->out.push_back(c->type);
                above.computed.emplace_back(c, col++);
            }
            if (!s->keys.empty())
            {
                s->out = cur.n->out;
                s->rows = cur.rows;
                s->width = cur.n->width;
                s->children.push_back(std::move(cur.n));
                cur.n = std::move(s);
            }
            wn->rows = cur.rows;
            wn->width = width_of(wn->out);
            wn->children.push_back(std::move(cur.n));
            cur.n = std::move(wn);
            l = std::move(above);
        }
    }
    // Set-returning functions in the select list: each input row once for every row of the longest of them.
    bool has_srfs = false;
    {
        std::vector<const bound::call*> srfs;
        bool nested = false;
        for (const target_entry& t : q.targets)
            srfs_in(*t.e, srfs, nested);
        if (nested)
            return fail("0A000", "a set-returning function in the arguments of another is not supported yet");
        if (!srfs.empty() && !project_set(srfs, cur, l))
            return false;
        has_srfs = !srfs.empty();
    }
    // The target list, junk targets included (ORDER BY's), as one projection.
    auto pr = make<project_node>();
    // A volatile target no sort key names is computed above the sort, as Postgres does: nextval() counts the rows kept.
    const bool late_ok = !q.order_by.empty() && !sorted_by_scan && q.distinct_on.empty() && !q.distinct && !has_srfs;
    std::vector<std::pair<uint16_t, program>> late;
    std::vector<uint32_t> late_reads;   // the input columns the late targets read, appended to the projection
    for (uint16_t ti = 0; ti < q.targets.size(); ++ti)
    {
        const target_entry& t = q.targets[ti];
        program p;
        // A group key is read by its own target: GROUP BY a, ROLLUP (b) of two targets of one column NULLs only b's.
        const auto key = std::find_if(l.computed.begin(), l.computed.end(), [&](const auto& c) { return c.first == t.e.get(); });
        if (key != l.computed.end())
            p = column_program(key->second, t.e->type);
        else if (!compile(*t.e, l, p))
            return false;
        if (late_ok && p.volatile_ &&
            std::none_of(q.order_by.begin(), q.order_by.end(), [&](const order_key& k) { return k.target == ti; }))
        {
            for (instruction& in : p.code)
                if (in.op == opcode::column)
                {
                    const auto at = static_cast<size_t>(
                        std::find(late_reads.begin(), late_reads.end(), in.b) - late_reads.begin());
                    if (at == late_reads.size())
                        late_reads.push_back(in.b);
                    in.b = static_cast<uint32_t>(q.targets.size() + at);
                }
            program null;
            null.regs.push_back(p.type);
            null.constants.push_back({datum{}, true});
            instruction c;
            c.op = opcode::constant;
            c.type = p.type;
            null.code.push_back(std::move(c));
            null.type = p.type;
            late.emplace_back(ti, std::move(p));
            p = std::move(null);
        }
        pr->out.push_back(p.type);
        pr->exprs.push_back(std::move(p));
    }
    for (const uint32_t c : late_reads)
    {
        pr->out.push_back(cur.n->out[c]);
        pr->exprs.push_back(column_program(static_cast<uint16_t>(c), cur.n->out[c]));
    }
    pr->rows = cur.rows;
    pr->width = width_of(pr->out);
    pr->children.push_back(std::move(cur.n));
    cur.n = std::move(pr);
    // Where each target's column is from here on: its own index until DISTINCT drops the junk ones.
    std::vector<uint16_t> column_at(q.targets.size());
    for (uint16_t i = 0; i < column_at.size(); ++i)
        column_at[i] = i;
    bool junk_gone = false;
    if (!q.distinct_on.empty())
    {
        // Sorted by the DISTINCT ON keys and then the rest of the ORDER BY, the first row of each run kept, as Postgres
        // plans it (Unique over Sort); the ORDER BY needs no sort of its own after.
        auto s = make<sort_node>(node_kind::sort);
        auto u = make<unique_node>();
        std::string line = "Sort Key: ";
        const auto add = [&](const order_key& k) {
            sort_key sk;
            sk.expr = column_program(k.target, cur.n->out[k.target]);
            sk.desc = k.desc;
            sk.nulls_first = k.nulls_first;
            line += (s->keys.empty() ? "" : ", ") + sort_key_text(*q.targets[k.target].e, q) + (k.desc ? " DESC" : "");
            s->keys.push_back(std::move(sk));
        };
        for (const order_key& k : q.distinct_on)
        {
            add(k);
            u->on.push_back(s->keys.back());
        }
        for (const order_key& k : q.order_by)
            if (std::none_of(q.distinct_on.begin(), q.distinct_on.end(),
                             [&](const order_key& d) { return d.target == k.target; }))
                add(k);
        s->details.push_back(std::move(line));
        s->out = cur.n->out;
        s->rows = cur.rows;
        s->width = cur.n->width;
        s->children.push_back(std::move(cur.n));
        u->out = s->out;
        u->rows = std::max(1.0, cur.rows / 2);
        u->width = s->width;
        u->children.push_back(std::move(s));
        cur.rows = u->rows;
        cur.n = std::move(u);
        sorted_by_scan = !q.distinct_resort;
    }
    else if (q.distinct)
    {
        // One row of each distinct output: a grouping by every visible target and no aggregates.  The junk ones (a
        // window's PARTITION BY and ORDER BY) are no part of the row and end here; ORDER BY names visible ones only.
        auto a = make<aggregate_node>(node_kind::hash_agg);
        for (uint16_t i = 0; i < q.targets.size(); ++i)
        {
            if (q.targets[i].junk)
                continue;
            column_at[i] = static_cast<uint16_t>(a->out.size());
            a->keys.push_back(column_program(i, cur.n->out[i]));
            a->out.push_back(cur.n->out[i]);
        }
        junk_gone = true;
        std::string line = "Group Key: ";
        for (uint16_t i = 0; i < q.targets.size(); ++i)
            if (!q.targets[i].junk)
                line += (line.size() > 11 ? ", " : "") + deparse(*q.targets[i].e, q);
        a->details.push_back(std::move(line));
        a->rows = std::max(1.0, cur.rows / 2);
        a->width = cur.n->width;
        a->children.push_back(std::move(cur.n));
        cur.rows = a->rows;
        cur.n = std::move(a);
    }
    if (!q.order_by.empty() && !sorted_by_scan)
    {
        // With LIMIT a top-n keeps only the first rows of the order, as many more as OFFSET skips.
        const bool top = q.limit && !q.with_ties;
        auto s = make<sort_node>(top ? node_kind::top_n : node_kind::sort);
        std::string line = "Sort Key: ";
        for (size_t i = 0; i < q.order_by.size(); ++i)
        {
            const order_key& k = q.order_by[i];
            sort_key sk;
            sk.expr = column_program(column_at[k.target], cur.n->out[column_at[k.target]]);
            sk.desc = k.desc;
            sk.nulls_first = k.nulls_first;
            s->keys.push_back(std::move(sk));
            line += (i ? ", " : "") + sort_key_text(*q.targets[k.target].e, q) + (k.desc ? " DESC" : "");
        }
        s->details.push_back(std::move(line));
        if (top)
        {
            program c;
            if (!compile(*q.limit, outer, c))
                return false;
            s->count = std::move(c);
            if (q.offset)
            {
                program o;
                if (!compile(*q.offset, outer, o))
                    return false;
                s->offset = std::move(o);
            }
        }
        s->out = cur.n->out;
        s->rows = cur.rows;
        s->width = cur.n->width;
        s->children.push_back(std::move(cur.n));
        cur.n = std::move(s);
    }
    // LIMIT over the top-n too: a NULL or negative count reads there as Postgres reads it.
    if (!limit(q, outer, cur.n))
        return false;
    if (!late.empty())
    {
        auto up = make<project_node>();
        for (uint16_t i = 0; i < q.targets.size(); ++i)
        {
            const auto it = std::find_if(late.begin(), late.end(), [&](const auto& x) { return x.first == i; });
            up->exprs.push_back(it != late.end() ? std::move(it->second) : column_program(i, cur.n->out[i]));
            up->out.push_back(cur.n->out[i]);
        }
        up->rows = cur.n->rows;
        up->width = width_of(up->out);
        up->children.push_back(std::move(cur.n));
        cur.n = std::move(up);
    }
    // The junk targets taken out again.
    if (!junk_gone && std::any_of(q.targets.begin(), q.targets.end(), [](const target_entry& t) { return t.junk; }))
    {
        auto pj = make<project_node>();
        for (uint16_t i = 0; i < q.targets.size(); ++i)
            if (!q.targets[i].junk)
            {
                pj->exprs.push_back(column_program(i, cur.n->out[i]));
                pj->out.push_back(cur.n->out[i]);
            }
        pj->rows = cur.n->rows;
        pj->width = width_of(pj->out);
        pj->children.push_back(std::move(cur.n));
        cur.n = std::move(pj);
    }
    rows = cur.n->rows;
    out = std::move(cur.n);
    return true;
}

bool planner::bind_text(const std::string& sql, const relation_desc& r, std::optional<type_ref> want,
                        bound::expr_ptr& out)
{
    if (!m_o.bind || !m_o.bind->catalog)
        return fail("XX000", "the planner was given no binding for the catalog's expressions");
    std::shared_ptr<const relation_desc> rel;
    for (const auto& sp : m_o.bind->catalog->relations())
        if (sp.get() == &r)
            rel = sp;
    bind_error be;
    if (!bind_expression(sql, rel, *m_o.bind, want, out, be))
        return fail(be.sqlstate, "in \"" + r.name + "\": " + be.message);
    return true;
}

namespace
{

// A table's own trees and columns as a change to it needs them, without its expressions.
void table_shape(const relation_desc& r, target_table& t)
{
    t.tree = r.tree;
    t.rowid_state = r.rowid_state;
    t.relation = r.name;
    t.missing = missing_values_of(r);
    for (const column_desc& c : r.columns)
    {
        t.columns.push_back(c.type);
        t.not_null.push_back(c.not_null && !c.dropped);
        t.dropped.push_back(c.dropped);
        t.names.push_back(c.name);
    }
    if (const index_desc* pk = r.primary())
        for (size_t k = 0; k < pk->columns.size(); ++k)
        {
            t.key.push_back(static_cast<uint16_t>(pk->columns[k] - 1));
            t.key_desc.push_back(k < pk->desc.size() && pk->desc[k]);
        }
}


target_table::index index_shape(const index_desc& x)
{
    target_table::index ix;
    ix.tree = x.tree;
    for (size_t k = 0; k < x.columns.size(); ++k)
    {
        ix.columns.push_back(static_cast<uint16_t>(x.columns[k] - 1));
        ix.desc.push_back(k < x.desc.size() && x.desc[k]);
    }
    ix.unique = x.unique;
    ix.nulls_not_distinct = x.nulls_not_distinct;
    ix.name = x.name;
    ix.vector = vector_method(x);
    return ix;
}

}   // namespace

bool planner::index_targets(const relation_desc& r, target_table& t)
{
    // A row of the table as range entry 0 sees it: each column at its place.
    layout row;
    for (size_t i = 0; i < r.columns.size(); ++i)
        row.cols[{0, static_cast<uint16_t>(i + 1)}] = static_cast<uint16_t>(i);
    t.slot_types = t.columns;
    t.slot_names = t.names;
    for (const index_desc& x : r.indexes)
    {
        if (x.primary)
            continue;
        target_table::index ix = index_shape(x);
        // An expression's value is the row's slot past its columns, computed when the row is written.
        for (size_t k = 0; k < x.columns.size(); ++k)
            if (x.columns[k] == 0)
            {
                const std::string& sql = k < x.exprs.size() ? x.exprs[k] : std::string();
                bound::expr_ptr b;
                target_table::expression ex;
                if (!bind_text(sql, r, std::nullopt, b) || !compile(*b, row, ex.p))
                    return false;
                ex.type = ex.p.type;
                if (collatable(ex.type.oid))
                    ex.type.coll = part_collation(x, k, ex.type.coll, m_o.bind);
                ix.columns[k] = static_cast<uint16_t>(t.slot_types.size());
                t.slot_types.push_back(ex.type);
                t.slot_names.push_back(index_expression_text(sql));
                t.exprs.push_back(std::move(ex));
            }
            // A column keyed by another collation than its own is a slot of its own, the column in that one.
            else if (const type_ref& ct = r.columns[static_cast<size_t>(x.columns[k] - 1)].type;
                     collatable(ct.oid) && !same_collation(part_collation(x, k, ct.coll, m_o.bind), ct.coll))
            {
                const std::string& name = r.columns[static_cast<size_t>(x.columns[k] - 1)].name;
                bound::expr_ptr b;
                target_table::expression ex;
                if (!bind_text(quote_identifier(name), r, std::nullopt, b) || !compile(*b, row, ex.p))
                    return false;
                ex.type = ex.p.type;
                ex.type.coll = part_collation(x, k, ct.coll, m_o.bind);
                ix.columns[k] = static_cast<uint16_t>(t.slot_types.size());
                t.slot_types.push_back(ex.type);
                t.slot_names.push_back(name);
                t.exprs.push_back(std::move(ex));
            }
        for (const constraint_desc& c : r.constraints)
            if (c.index == x.id)
            {
                ix.deferrable = c.deferrable;
                ix.initially_deferred = c.initially_deferred;
            }
        if (x.where_sql)
        {
            bound::expr_ptr w;
            program p;
            if (!bind_text(*x.where_sql, r, type_ref{types::bool_, -1}, w) || !compile(*w, row, p))
                return false;
            ix.where = std::move(p);
        }
        if (gist::keyed_items(x.method))
            for (size_t k = 0; k < ix.columns.size(); ++k)
            {
                const type_oid ty = t.slot_types[ix.columns[k]].oid;
                gin::opclass c{};
                std::string state, msg;
                if (!gist::index_class(x.am.empty() ? x.method : x.am, k < x.opclass.size() ? x.opclass[k] : std::string(), ty,
                                       format_type(ty, -1), true, c, state, msg))
                    return fail(state, msg);
                ix.gin.push_back(c);
            }
        // An EXCLUDE's index: each part's operator, called on the existing row's value and the new one's.
        for (const constraint_desc& c : r.constraints)
            if (c.k == constraint_desc::kind::exclusion && c.index == x.id && !ix.gin.empty())
            {
                auto spec = std::make_shared<exclusion_spec>();
                spec->name = c.name;
                spec->cls = ix.gin;
                for (size_t k = 0; k < ix.columns.size(); ++k)
                {
                    const type_ref ty = t.slot_types[ix.columns[k]];
                    const std::string op = k < c.exclude_names.size() ? c.exclude_names[k] : std::string("=");
                    resolved res;
                    db_error err;
                    // A class in Lua calls its own operator's function (base_type_hooks::gist_class::holds).
                    if (ix.gin[k] == gin::opclass::lua_ops)
                        res.func = nullptr;
                    else if (!resolve_operator(op, ty.oid, ty.oid, res, err) || !res.func || !res.func->fn)
                        return fail("XX000", "the operator of exclusion constraint \"" + c.name + "\" is gone");
                    spec->types.push_back(type_ref{ty.oid, ty.typmod});
                    spec->ops.push_back(op);
                    spec->fns.push_back(res.func);
                    spec->args.push_back({res.args.size() > 0 ? res.args[0] : ty.oid, res.args.size() > 1 ? res.args[1] : ty.oid});
                    if (ix.gin[k] == gin::opclass::scalar_ops)
                        spec->equal.push_back(static_cast<uint8_t>(k));
                    else if (spec->grid < 0)
                        spec->grid = static_cast<int>(k);
                }
                ix.exclude = std::move(spec);
            }
        t.indexes.push_back(std::move(ix));
    }
    return true;
}

bool planner::domain_targets(const relation_desc& r, target_table& t)
{
    const catalog_view* cat = m_o.bind ? m_o.bind->catalog : nullptr;
    t.domain_not_null.assign(r.columns.size(), std::string());
    if (!cat)
        return true;
    for (size_t i = 0; i < r.columns.size(); ++i)
    {
        const column_desc& c = r.columns[i];
        const domain_desc* d = c.domain && !c.dropped ? cat->domain(c.domain) : nullptr;
        if (!d)
            continue;
        layout row;
        row.cols[{0, 1}] = static_cast<uint16_t>(i);
        if (d->base.oid != c.type.oid || d->base_domain)
        {
            // An array of the domain, or a domain AS d[]: held by a domain cast, which fails itself, element by
            // element for the first.
            std::shared_ptr<const bound::domain_rule> rule;
            bind_error be;
            if (!domain_rule_of(*d, *m_o.bind, rule, be))
                return fail(be.sqlstate, be.message);
            if (!rule)
                continue;
            auto col = std::make_unique<bound::column>();
            col->attno = 1;
            col->type = c.type;
            auto cast = std::make_unique<bound::cast>();
            cast->type = c.type;
            cast->explicit_ = true;
            cast->domain = std::move(rule);
            cast->domain_elements = d->base.oid != c.type.oid;
            cast->arg = std::move(col);
            auto is_null = std::make_unique<bound::test>(bound::kind::null_test);
            is_null->type = {types::bool_, -1};
            is_null->arg = std::move(cast);
            auto yes = std::make_unique<bound::constant>();
            yes->type = {types::bool_, -1};
            yes->text = "true";
            bound::list either(bound::kind::or_);
            either.type = {types::bool_, -1};
            either.args.push_back(std::move(is_null));
            either.args.push_back(std::move(yes));
            target_table::check ck;
            if (!compile(either, row, ck.expr))
                return false;
            ck.name = d->name;
            ck.domain = d->name;
            ck.column = c.name;
            t.checks.push_back(std::move(ck));
            continue;
        }
        if (d->not_null)
            t.domain_not_null[i] = d->name;
        for (const domain_desc::check& k : d->checks)
        {
            bound::expr_ptr e;
            bind_error be;
            if (!bind_expression(k.sql, domain_value_relation(*d), *m_o.bind, type_ref{types::bool_, -1}, e, be))
                return fail(be.sqlstate, "in domain \"" + d->name + "\": " + be.message);
            target_table::check ck;
            if (!compile(*e, row, ck.expr))
                return false;
            ck.name = k.name;
            ck.domain = d->name;
            ck.column = c.name;
            t.checks.push_back(std::move(ck));
        }
    }
    return true;
}

// The table's stored generated columns, each as a program over its row.
bool planner::generated_targets(const relation_desc& r, target_table& t)
{
    layout row;
    for (size_t i = 0; i < r.columns.size(); ++i)
        row.cols[{0, static_cast<uint16_t>(i + 1)}] = static_cast<uint16_t>(i);
    for (size_t i = 0; i < r.columns.size(); ++i)
    {
        const column_desc& c = r.columns[i];
        if (!c.generated_sql || c.dropped)
            continue;
        bound::expr_ptr e;
        program p;
        if (!bind_text(*c.generated_sql, r, c.type, e) || !compile(*e, row, p))
            return false;
        t.generated.emplace_back(static_cast<uint16_t>(i), std::move(p));
    }
    for (size_t i = 0; i < r.columns.size(); ++i)
    {
        const column_desc& c = r.columns[i];
        if (!c.on_update_sql || c.dropped)
            continue;
        bound::expr_ptr e;
        program p;
        if (!bind_text(*c.on_update_sql, r, c.type, e) || !compile(*e, row, p))
            return false;
        t.on_update.emplace_back(static_cast<uint16_t>(i), std::move(p));
    }
    return true;
}

bool planner::published_identity(const relation_desc& r, node_kind k)
{
    const catalog_view* cat = m_o.bind ? m_o.bind->catalog : nullptr;
    if (!cat || r.temporary || (k != node_kind::update && k != node_kind::delete_))
        return true;
    const bool update = k == node_kind::update;
    std::vector<bool> ident(r.columns.size() + 1, false);
    bool has = false;
    if (r.replica_identity == 'f')
    {
        for (size_t a = 1; a <= r.columns.size(); ++a)
            if (!r.columns[a - 1].dropped)
                ident[a] = has = true;
    }
    else if (const index_desc* pk = r.identity_index())
        for (const int16_t a : pk->columns)
            if (a > 0 && static_cast<size_t>(a) <= r.columns.size())
                ident[static_cast<size_t>(a)] = has = true;
    const std::string what = update ? "cannot update table \"" + r.name + "\"" : "cannot delete from table \"" + r.name + "\"";
    const auto refuse = [&](std::string_view state, std::string message, std::string detail, std::string hint) {
        fail(state, std::move(message));
        m_err.detail = std::move(detail);
        m_err.hint = std::move(hint);
        return false;
    };
    layout row;
    for (size_t i = 0; i < r.columns.size(); ++i)
        row.cols[{0, static_cast<uint16_t>(i + 1)}] = static_cast<uint16_t>(i);
    for (const publication_desc& p : cat->publications())
    {
        if (!(update ? p.update : p.remove))
            continue;
        const publication_desc::table* in = nullptr;
        for (const auto& pt : p.tables)
            if (pt.relation == r.id)
                in = &pt;
        const bool schema = std::any_of(p.schemas.begin(), p.schemas.end(), [&](const auto& s) { return s.second == r.schema; });
        if (!in && !schema && !p.all_tables)
            continue;
        if (!has)
            return refuse("55000", what + " because it does not have a replica identity and publishes " +
                                       (update ? "updates" : "deletes"), "",
                          std::string("To enable ") + (update ? "updating" : "deleting from") +
                              " the table, set REPLICA IDENTITY using ALTER TABLE.");
        if (!in)
            continue;
        if (in->where)
        {
            std::shared_ptr<const relation_desc> rel;
            for (const auto& sp : cat->relations())
                if (sp.get() == &r)
                    rel = sp;
            bound::expr_ptr e;
            bind_error be;
            program f;
            if (rel && bind_expression(*in->where, rel, *m_o.bind, type_ref{types::bool_, -1}, e, be) && compile(*e, row, f))
            {
                for (const instruction& ins : f.code)
                    if (ins.op == opcode::column && (ins.b + 1 >= ident.size() || !ident[ins.b + 1]))
                        return refuse("42P10", what,
                                      "Column used in the publication WHERE expression is not part of the replica identity.", "");
            }
            else
                m_err = {};
        }
        if (!in->columns.empty())
            for (size_t a = 1; a < ident.size(); ++a)
                if (ident[a] && std::find(in->columns.begin(), in->columns.end(), static_cast<int16_t>(a)) == in->columns.end())
                    return refuse("42P10", what, "Column list used by the publication does not cover the replica identity.", "");
    }
    return true;
}

bool planner::make_target(const relation_desc& r, target_table& t)
{
    // A row of the table as range entry 0 sees it: each column at its place.
    layout row;
    for (size_t i = 0; i < r.columns.size(); ++i)
        row.cols[{0, static_cast<uint16_t>(i + 1)}] = static_cast<uint16_t>(i);
    table_shape(r, t);
    if (!index_targets(r, t) || !generated_targets(r, t) || !domain_targets(r, t))
        return false;
    if (r.place)
    {
        t.remote = r.place;
        t.remote_table = part_table(r.id);
        for (const column_desc& c : r.columns)
        {
            t.remote_names.push_back(c.dropped ? std::string() : quote_identifier(c.name));
            t.remote_types.push_back(c.dropped ? std::string() : part_type(c.type));
        }
        if (std::find(m_root.part_slots.begin(), m_root.part_slots.end(), r.place - 1) == m_root.part_slots.end())
            m_root.part_slots.push_back(r.place - 1);
    }
    const catalog_view* cat = m_o.bind ? m_o.bind->catalog : nullptr;
    // The table's checks in the order of their names, as ExecConstraints meets them; NOT ENFORCED ones never run.
    std::vector<const constraint_desc*> checks;
    for (const constraint_desc& c : r.constraints)
        if (c.k == constraint_desc::kind::check && c.check_sql && c.enforced)
            checks.push_back(&c);
    std::sort(checks.begin(), checks.end(),
              [](const constraint_desc* a, const constraint_desc* b) { return a->name < b->name; });
    for (const constraint_desc* c : checks)
    {
        bound::expr_ptr e;
        target_table::check ck;
        if (!bind_text(*c->check_sql, r, type_ref{types::bool_, -1}, e) || !compile(*e, row, ck.expr))
            return false;
        ck.name = c->name;
        t.checks.push_back(std::move(ck));
    }
    t.full_identity = r.replica_identity == 'f';
    // A filter that no longer binds (its table changed since) filters nothing, as one Postgres could not have kept.
    if (cat && !r.temporary)
        for (const publication_desc& p : cat->publications())
            for (const auto& pt : p.tables)
                if (pt.relation == r.id && pt.where)
                {
                    std::shared_ptr<const relation_desc> rel;
                    for (const auto& sp : cat->relations())
                        if (sp.get() == &r)
                            rel = sp;
                    bound::expr_ptr e;
                    bind_error be;
                    program f;
                    if (rel && bind_expression(*pt.where, rel, *m_o.bind, type_ref{types::bool_, -1}, e, be) &&
                        compile(*e, row, f))
                        t.row_filters.emplace_back(p.id, std::move(f));
                    else
                        m_err = {};
                }
    // A key's clone for a partition of the table it references is checked by the key itself.
    const auto clone_here = [](const relation_desc& holder, const constraint_desc& c) {
        return c.parent && std::any_of(holder.constraints.begin(), holder.constraints.end(),
                                       [&](const constraint_desc& x) { return x.id == c.parent; });
    };
    for (const constraint_desc& c : r.constraints)
    {
        if (c.k != constraint_desc::kind::foreign || !c.enforced || !cat || r.triggers_disabled || fk_off() ||
            clone_here(r, c))
            continue;
        const relation_desc* ref = cat->relation(c.ref_relation);
        if (!ref)
            return fail("XX000", "foreign key \"" + c.name + "\" references a relation that is gone");
        // The referenced key: the primary key when its columns are the referenced ones, else that unique index.
        const index_desc* by = nullptr;
        for (const index_desc& x : ref->indexes)
            if ((x.primary || x.unique) && x.columns.size() == c.ref_columns.size() && !keyed_otherwise(*ref, x, m_o.bind) &&
                std::is_permutation(x.columns.begin(), x.columns.end(), c.ref_columns.begin()) && (!by || x.primary))
                by = &x;
        if (!by)
            return fail("42830", "there is no unique constraint matching given keys for referenced table \"" +
                                     ref->name + "\"");
        target_table::foreign_key fk;
        fk.name = c.name;
        fk.ref_relation = ref->name;
        fk.match_full = c.match_full;
        fk.deferrable = c.deferrable;
        fk.initially_deferred = c.initially_deferred;
        fk.ref_primary = by->primary;
        fk.ref_tree = by->primary ? ref->tree : by->tree;
        for (size_t k = 0; k < by->columns.size(); ++k)
        {
            const auto at = static_cast<size_t>(std::find(c.ref_columns.begin(), c.ref_columns.end(), by->columns[k]) -
                                                c.ref_columns.begin());
            fk.columns.push_back(static_cast<uint16_t>(c.columns[at] - 1));
            fk.ref_types.push_back(ref->columns[static_cast<size_t>(by->columns[k] - 1)].type);
            fk.ref_desc.push_back(k < by->desc.size() && by->desc[k]);
            fk.ref_at.push_back(static_cast<uint16_t>(by->columns[k] - 1));
        }
        if (ref->k == relation_desc::kind::partitioned)
        {
            fk.ref_router = partition_router::build(*cat, *ref, m_o.time_zone);
            if (!fk.ref_router)
                return fail("XX000", "the partitions of \"" + ref->name + "\" do not resolve");
            // Each leaf's own key over the same columns: its primary key, else its unique index.
            for (const partition_router::leaf& lf : fk.ref_router->leaves())
            {
                const index_desc* in = nullptr;
                for (const index_desc& x : lf.rel->indexes)
                {
                    bool same = (x.primary || x.unique) && !x.where_sql && x.exprs.empty() && x.columns.size() == by->columns.size();
                    for (size_t k = 0; same && k < by->columns.size(); ++k)
                        same = x.columns[k] - 1 == lf.from_parent[static_cast<size_t>(by->columns[k] - 1)];
                    if (same && (!in || x.primary))
                        in = &x;
                }
                if (!in)
                    return fail("42830", "there is no unique constraint matching given keys for referenced table \"" +
                                             lf.rel->name + "\"");
                fk.ref_leaves.emplace_back(in->primary ? lf.rel->tree : in->tree, in->primary);
            }
        }
        t.foreign_keys.push_back(std::move(fk));
    }
    if (!cat)
        return true;
    // The foreign keys that reference this table, each with its table's shape for the follow-on changes.
    // A partitioned referencing table's rows are its leaves', each with the key's columns as its own.
    const auto add_referencing = [&](const relation_desc& holder, const constraint_desc& key, const relation_desc& leaf,
                                     const std::vector<int16_t>* from_parent) -> bool {
        const auto here = [&](int16_t a) {
            return from_parent ? static_cast<int16_t>((*from_parent)[static_cast<size_t>(a - 1)] + 1) : a;
        };
        constraint_desc lc = key;
        for (int16_t& a : lc.columns)
            a = here(a);
        for (int16_t& a : lc.set_columns)
            a = here(a);
        const relation_desc* child = &leaf;
        {
            target_table::referencing rf;
            rf.child_relation = holder.name;
            rf.cloned = key.parent != 0;
            // A row moved by an UPDATE of a table above answers by that table's key, as its trigger does.
            for (const constraint_desc* up = &key; up && up->parent;)
            {
                const constraint_desc* next = nullptr;
                for (const constraint_desc& x : holder.constraints)
                    if (x.id == up->parent)
                        next = &x;
                if (next)
                    rf.levels.emplace_back(next->ref_relation, next->name);
                up = next;
            }
            const constraint_desc& c = lc;
            rf.name = c.name;
            rf.on_delete = c.on_delete;
            rf.on_update = c.on_update;
            rf.deferrable = c.deferrable;
            rf.initially_deferred = c.initially_deferred;
            // The key in the order of an index of the child that starts with the foreign key's columns, if one does.
            std::vector<size_t> order(c.columns.size());
            for (size_t k = 0; k < order.size(); ++k)
                order[k] = k;
            for (const index_desc& x : child->indexes)
            {
                if (expression_index(x) || gist::keyed_items(x.method) || vector_method(x) || keyed_otherwise(*child, x, m_o.bind) || x.columns.size() < c.columns.size() ||
                    !std::is_permutation(x.columns.begin(), x.columns.begin() + static_cast<ptrdiff_t>(c.columns.size()),
                                         c.columns.begin()))
                    continue;
                rf.child_index = x.primary ? child->tree : x.tree;
                for (const int16_t a : x.columns)
                    rf.child_index_columns.push_back(child->columns[static_cast<size_t>(a - 1)].type);
                if (!x.primary)
                {
                    if (const index_desc* cpk = child->primary())
                        for (const int16_t a : cpk->columns)
                            rf.child_index_columns.push_back(child->columns[static_cast<size_t>(a - 1)].type);
                    else
                        rf.child_index_columns.push_back({types::int8, -1});
                }
                for (size_t k = 0; k < c.columns.size(); ++k)
                    order[k] = static_cast<size_t>(std::find(c.columns.begin(), c.columns.end(), x.columns[k]) -
                                                   c.columns.begin());
                break;
            }
            for (const size_t k : order)
            {
                rf.key.push_back(static_cast<uint16_t>(c.ref_columns[k] - 1));
                rf.child_columns.push_back(static_cast<uint16_t>(c.columns[k] - 1));
            }
            for (const int16_t a : c.set_columns)
                rf.set_columns.push_back(static_cast<uint16_t>(a - 1));
            // SET DEFAULT: each key column's default, NULL for one without.
            if (c.on_delete == fk_action::set_default || c.on_update == fk_action::set_default)
                for (const uint16_t cc : rf.child_columns)
                {
                    const column_desc& col = child->columns[cc];
                    if (!default_of(col))
                        continue;
                    bound::expr_ptr d;
                    program p;
                    if (!bind_text(*default_of(col), *child, col.type, d) || !compile(*d, layout{}, p))
                        return false;
                    m_kept.push_back(std::move(d));
                    rf.defaults.emplace_back(cc, std::move(p));
                }
            // The child whole: its checks, its own foreign keys and the tables that reference it in turn.
            rf.child = fk_target(*child);
            if (!rf.child)
                return false;
            t.referenced_by.push_back(std::move(rf));
        }
        return true;
    };
    for (const relation_desc* holder : cat->referencing(r.id))
        for (const constraint_desc& c : holder->constraints)
        {
            // A partition's clone of its table's key answers through that key.
            if (c.k != constraint_desc::kind::foreign || !c.enforced || c.ref_relation != r.id || r.triggers_disabled ||
                fk_off() || (c.parent && !clone_here(*holder, c)))
                continue;
            if (holder->k != relation_desc::kind::partitioned)
            {
                if (!add_referencing(*holder, c, *holder, nullptr))
                    return false;
                continue;
            }
            const auto router = partition_router::build(*cat, *holder, m_o.time_zone);
            if (!router)
                return fail("XX000", "the partitions of \"" + holder->name + "\" do not resolve");
            for (const partition_router::leaf& lf : router->leaves())
                if (!add_referencing(*holder, c, *lf.rel, &lf.from_parent))
                    return false;
        }
    return true;
}

std::shared_ptr<target_table> planner::fk_target(const relation_desc& r)
{
    if (const auto it = m_fk_targets.find(r.id); it != m_fk_targets.end())
        return it->second;
    auto t = std::make_shared<target_table>();
    m_fk_targets.emplace(r.id, t);
    m_root.fk_targets.all.push_back(t);
    return make_target(r, *t) ? t : nullptr;
}

bool planner::plan_changes(const query& q)
{
    for (size_t i = 0; i < q.ctes.size(); ++i)
    {
        const query& c = *q.ctes[i].q;
        if (c.cmd == query::command::select || c.cmd == query::command::values)
            continue;
        node_ptr n;
        if (!plan_changes(c) || !plan_dml(c, n))
            return false;
        auto m = make<materialize_node>();
        m->out = n->out;
        m->rows = n->rows;
        m->width = n->width;
        m->label = " " + q.ctes[i].name;
        m->children.push_back(std::move(n));
        m_root.subplans.push_back(std::move(m));
        const auto at = static_cast<uint32_t>(m_root.subplans.size() - 1);
        m_ctes.emplace(std::make_pair(&q, static_cast<int>(i)), at);
        (q.ctes[i].references ? m_root.first : m_root.after).push_back(at);
    }
    return true;
}

// ── triggers ────────────────────────────────────────────────────────────────

bool planner::row_triggers(const relation_desc& r, const query* q, node_kind k, modify_node& m)
{
    if (r.triggers.empty() || !m_o.bind || !m_o.bind->catalog)
        return true;
    const catalog_view& cat = *m_o.bind->catalog;
    const uint16_t op = k == node_kind::insert ? trigger_insert : k == node_kind::update ? trigger_update : trigger_delete;
    const bool conflict_update = q && k == node_kind::insert && q->on_conflict && q->on_conflict->do_update;
    const auto* set = !q ? nullptr : k == node_kind::update ? &q->set : conflict_update ? &q->on_conflict->set : nullptr;
    const schema_desc* sc = cat.schema(r.schema);
    for (const trigger_desc& t : r.triggers)
    {
        if (t.enabled == 'D' || t.enabled == 'R')
            continue;
        // UPDATE OF: the SET must name one of its columns.
        bool on_update = true;
        if (!t.columns.empty())
        {
            on_update = false;
            if (set)
                for (const auto& [col, e] : *set)
                    for (const int16_t a : t.columns)
                        on_update = on_update || r.columns[col].attnum == a;
        }
        const bool fires = (t.type & op) || (conflict_update && (t.type & trigger_update) && on_update);
        if (!fires || (k == node_kind::update && !on_update))
            continue;
        const function_desc* f = cat.function(t.function);
        if (!f)
            return fail("XX000", "trigger \"" + t.name + "\" runs a function that is gone");
        if (!(t.type & trigger_row))
        {
            trigger_event ev;
            ev.function = f->id;
            ev.relation = r.id;
            ev.name = t.name;
            ev.type = t.type;
            ev.op = op == trigger_insert ? 'I' : op == trigger_update ? 'U' : 'D';
            ev.args = t.args;
            auto& to = t.type & trigger_before ? m_root.before_statement : m_root.after_statement;
            // A trigger once per statement, however many of its changes reach it (WITH's).
            bool seen = false;
            for (const trigger_event& x : to)
                seen = seen || (x.relation == ev.relation && x.name == ev.name && x.op == ev.op);
            if (!seen)
                to.push_back(std::move(ev));
            continue;
        }
        row_trigger rt;
        rt.id = t.id;
        rt.function = f->id;
        rt.relation = r.id;
        rt.name = t.name;
        rt.function_name = f->name;
        rt.type = t.type;
        rt.on_update = on_update;
        rt.args = t.args;
        rt.table = r.name;
        rt.schema = sc ? sc->name : std::string();
        auto frame = std::make_shared<pl_frame>(trigger_frame(r, row_type_of(r), true, true, true));
        bind_context cx = *m_o.bind;
        cx.frame = frame.get();
        const std::string where = " (in trigger \"" + t.name + "\" of \"" + r.name + "\", function " + f->name + "())";
        const auto bind = [&](const std::string& text, std::optional<type_ref> want, program& out) -> bool {
            bound::expr_ptr e;
            bind_error be;
            if (!bind_expression(text, nullptr, cx, want, e, be, expression_kind::plpgsql))
            {
                // The body's expressions name their step in CONTEXT; WHEN's names the trigger.
                fail(be.sqlstate, m_pl.label.empty() ? be.message + where : be.message);
                m_err.detail = be.detail;
                m_err.hint = be.hint;
                if (!m_pl.label.empty() && be.position > 7)
                {
                    m_err.position = be.position - 7;
                    m_err.internal_query = text;
                }
                return false;
            }
            const layout none;
            const bool ok = pl_compile(*e, none, text, out);
            m_kept.push_back(std::move(e));
            return ok;
        };
        rt.subplans_from = static_cast<uint32_t>(m_root.subplans.size());
        if (t.when_sql && !bind(*t.when_sql, type_ref{types::bool_, -1}, rt.when.emplace()))
            return false;
        if ((t.type & trigger_before) && f->lua())
        {
            // The session's host runs it with the row by column names, past what the plan compiles.
            rt.lua = routine_info(*f)->routine;
            for (const column_desc& c : r.columns)
                rt.columns.push_back(c.name);
        }
        else if (t.type & trigger_before)
        {
            if (f->language != "plpgsql")
                return fail("0A000", "a trigger function in language " + f->language + " is not supported" + where);
            pl_block blk;
            db_error pe;
            if (!parse_plpgsql(f->body, blk, pe))
                return fail(pe.sqlstate, pe.message + where);
            if (const std::string why = before_row_refusal(blk); !why.empty())
                return fail("0A000", why + where);
            rt.vars_first = static_cast<uint32_t>(frame->slots.size());
            rt.label = f->name + "()";
            rt.line = blk.line;
            bind_error be;
            if (!declare_vars(blk, cx, *frame, be))
                return fail(be.sqlstate, be.message + where);
            const pl_scope body_scope(*this, rt.label);
            std::string init_folds;
            m_pl.folds = &init_folds;
            for (const pl_var& v : blk.vars)
            {
                const size_t slot = rt.vars_first + rt.var_init.size();
                rt.var_names.push_back(v.name);
                rt.var_not_null.push_back(v.not_null);
                auto& init = rt.var_init.emplace_back();
                if (v.init && !bind(*v.init, frame->slots[slot].type, init.emplace()))
                {
                    pl_place(nullptr, blk.line);
                    return false;
                }
            }
            m_pl.folds = nullptr;
            if (!init_folds.empty())
                rt.init_folds = pl_expr_line("PL/pgSQL expression", init_folds);
            if (!pl_steps(blk.body, *frame, cx, bind, rt.body, where))
                return false;
        }
        for (const pl_frame::slot& s : frame->slots)
            rt.frame.push_back(s.type);
        rt.subplans_to = static_cast<uint32_t>(m_root.subplans.size());
        (t.type & trigger_before ? m.before_row : m.after_row).push_back(std::move(rt));
    }
    return true;
}

bool planner::pl_steps(const std::vector<pl_stmt>& in, pl_frame& frame, const bind_context& cx,
                       const std::function<bool(const std::string&, std::optional<type_ref>, program&)>& bind,
                       std::vector<pl_step>& out, const std::string& where, const type_ref* returns)
{
    using K = pl_stmt::kind;
    const type_ref text{types::text, -1}, boolean{types::bool_, -1}, int8{types::int8, -1}, int4{types::int4, -1};
    // A query's columns as the binder gives them, for a FOR over its rows or an INTO a record.
    const auto columns_of = [&](const std::string& sql, std::vector<std::string>& names, std::vector<type_ref>& ts) {
        std::vector<ast::statement_ptr> stmts;
        ast::parse_error pe;
        std::unique_ptr<query> bq;
        bind_error be;
        if (!ast::parse(sql, stmts, pe) || stmts.size() != 1)
            return fail(pe.sqlstate.empty() ? "42601" : pe.sqlstate, pe.message + where);
        if (!db::bind(*stmts[0], cx, bq, be))
            return fail(be.sqlstate, be.message + where);
        for (const target_entry& te : bq->targets)
            if (!te.junk)
            {
                names.push_back(te.name);
                ts.push_back(te.e->type.oid == types::unknown ? text : te.e->type);
            }
        return true;
    };
    const auto type_name = [&](type_ref t) { return format_type(*cx.catalog, t.oid, t.typmod, cx.search_path); };
    const auto slot_of = [&](const std::string& target, uint32_t& at) {
        const size_t dot = target.find('.');
        const int s = dot == std::string::npos ? frame.find("", target)
                                               : frame.find(target.substr(0, dot), target.substr(dot + 1));
        if (s < 0)
            return fail("42601", "\"" + target + "\" is not a known variable" + where);
        at = static_cast<uint32_t>(s);
        return true;
    };
    for (const pl_stmt& st : in)
    {
        pl_step x;
        std::string folds;
        // A step that does not plan names itself in the error, the innermost one only.
        struct placing
        {
            planner& p;
            const pl_stmt& st;
            std::string* outer;
            bool ok{false};
            ~placing()
            {
                p.m_pl.folds = outer;
                if (!ok)
                    p.pl_place(&st, st.line);
            }
        } guard{*this, st, std::exchange(m_pl.folds, &folds)};
        switch (st.k)
        {
        case K::assign:
            x.k = pl_step::kind::assign;
            if (!slot_of(st.targets[0], x.slot) || !bind(st.text, frame.slots[x.slot].type, x.value))
                return false;
            break;
        case K::block:
        case K::loop:
            x.k = st.k == K::block ? pl_step::kind::block : pl_step::kind::loop;
            x.label = st.label;
            if (!pl_steps(st.body, frame, cx, bind, x.body, where, returns))
                return false;
            break;
        case K::while_:
            x.k = pl_step::kind::while_;
            x.label = st.label;
            if (!bind(st.text, boolean, x.cond.emplace()) || !pl_steps(st.body, frame, cx, bind, x.body, where, returns))
                return false;
            break;
        case K::exit_:
        case K::continue_:
            x.k = st.k == K::exit_ ? pl_step::kind::exit_ : pl_step::kind::continue_;
            x.label = st.label;
            if (!st.text.empty() && !bind(st.text, boolean, x.cond.emplace()))
                return false;
            break;
        case K::for_int:
        {
            // The bounds read outside the loop; its variable a slot of its own, seen by the steps inside alone.
            x.k = pl_step::kind::for_int;
            x.label = st.label;
            x.reverse = st.strict;
            if (!bind(st.text, int4, x.value) || !bind(st.upper, int4, x.args.emplace_back()) ||
                (!st.by.empty() && !bind(st.by, int4, x.args.emplace_back())))
                return false;
            // A variable of the same name outside is shadowed inside, as Postgres' inner namespace does.
            std::vector<size_t> shadowed;
            for (size_t i = 0; i < frame.slots.size(); ++i)
                if (frame.slots[i].record.empty() && frame.slots[i].name == st.targets[0])
                {
                    shadowed.push_back(i);
                    frame.slots[i].record = pl_frame::hidden;
                }
            x.slot = static_cast<uint32_t>(frame.slots.size());
            frame.slots.push_back({"", st.targets[0], int4});
            const bool ok = pl_steps(st.body, frame, cx, bind, x.body, where, returns);
            frame.slots[x.slot].record = pl_frame::hidden;
            for (const size_t i : shadowed)
                frame.slots[i].record.clear();
            if (!ok)
                return false;
            break;
        }
        case K::for_query:
        {
            // The rows read once, as an array of records of the targets' types; each turn sets the targets.
            x.k = pl_step::kind::for_rows;
            x.label = st.label;
            std::vector<std::string> names;
            std::vector<type_ref> ts;
            if (!columns_of(st.text, names, ts))
                return false;
            std::vector<size_t> slots;
            const pl_frame::record* rec = nullptr;
            bind_error be;
            if (!pl_targets(frame, st.targets, slots, rec, be))
                return fail("42601", "loop variable of loop over rows must be a record variable or list of scalar "
                                     "variables" + where);
            if (rec && !rec->row_type)
            {
                bool changed = false;
                pl_shape(frame, rec->name, names, ts, changed);
                rec = frame.record_of(st.targets[0]);
                slots.clear();
                for (size_t i = rec->first; i < rec->first + rec->count; ++i)
                    slots.push_back(i);
            }
            std::string cols, row;
            for (size_t i = 1; i <= names.size(); ++i)
                cols += (i > 1 ? ", c" : "c") + std::to_string(i);
            for (size_t i = 0; i < slots.size(); ++i)
            {
                const std::string v = i < names.size() ? "pl_q.c" + std::to_string(i + 1) : std::string("NULL");
                row += (i ? ", CAST(" : "CAST(") + v + " AS " + type_name(frame.slots[slots[i]].type) + ")";
                x.slots.push_back(static_cast<uint32_t>(slots[i]));
            }
            if (slots.empty())
                row = "NULL";
            if (!bind("ARRAY(SELECT ROW(" + row + ") FROM (" + st.text + ") AS pl_q" +
                          (names.empty() ? std::string() : "(" + cols + ")") + ")",
                      std::nullopt, x.value) ||
                !pl_steps(st.body, frame, cx, bind, x.body, where, returns))
                return false;
            break;
        }
        case K::foreach_:
        {
            x.k = pl_step::kind::foreach_;
            x.label = st.label;
            x.slice = st.slice;
            if (!slot_of(st.targets[0], x.slot))
                return false;
            const type_ref var = frame.slots[x.slot].type;
            const type_info* vi = type_of(var.oid);
            program probe;
            if (!bind(st.text, std::nullopt, probe))
                return false;
            const type_info* ai = type_of(probe.type.oid);
            if (!ai || !ai->element)
                return fail("42804", "FOREACH expression must yield an array, not type " + type_name(probe.type) + where);
            const bool var_array = vi && vi->element;
            if (st.slice == 0 && var_array)
                return fail("42804", "FOREACH loop variable must not be of an array type" + where);
            if (st.slice > 0 && !var_array)
                return fail("42804", "FOREACH ... SLICE loop variable must be of an array type" + where);
            const type_ref want = st.slice > 0 ? var : type_ref{vi && vi->array ? vi->array : ai->oid, -1};
            if (!bind(st.text, want, x.value) || !pl_steps(st.body, frame, cx, bind, x.body, where, returns))
                return false;
            break;
        }
        case K::execute:
        case K::for_execute:
            return fail("0A000", "EXECUTE is not supported here" + where);
        case K::if_:
            x.k = pl_step::kind::if_;
            for (const auto& [cond, body] : st.branches)
            {
                auto& b = x.branches.emplace_back();
                if (!bind(cond, boolean, b.first) || !pl_steps(body, frame, cx, bind, b.second, where, returns))
                    return false;
            }
            if (!pl_steps(st.otherwise, frame, cx, bind, x.otherwise, where, returns))
                return false;
            break;
        case K::return_next:
        case K::return_query:
        {
            const bool next = st.k == K::return_next;
            if (!returns || !m_pl.elem)
                return fail("42804", std::string("cannot use RETURN ") + (next ? "NEXT" : "QUERY") +
                                         " in a non-SETOF function" + where);
            const bool given = st.text.find_first_not_of(" \t\r\n") != std::string::npos;
            if (next)
            {
                if (given && !m_pl.out.empty())
                    return fail("42804", "RETURN NEXT cannot have a parameter in function with OUT parameters" + where);
                if (!given && m_pl.out.empty())
                    return fail("42601", "RETURN NEXT must have a parameter" + where);
                x.k = pl_step::kind::return_next;
                if (!bind(given ? st.text : m_pl.out, *m_pl.elem, x.value))
                    return false;
                break;
            }
            if (!return_query(st.text, cx, where, x, bind))
                return false;
            break;
        }
        case K::return_:
        {
            std::string w;
            for (const char c : st.text)
                if (!std::isspace(static_cast<unsigned char>(c)))
                    w += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (returns && m_pl.elem)
            {
                // A set's RETURN ends it; its rows came from RETURN NEXT and RETURN QUERY.
                if (!w.empty())
                {
                    fail("42804", "RETURN cannot have a parameter in function returning set" + where);
                    m_err.hint = "Use RETURN NEXT or RETURN QUERY.";
                    return false;
                }
                x.k = pl_step::kind::return_null;
                break;
            }
            if (returns && !m_pl.out.empty())
            {
                if (!w.empty())
                    return fail("42804", "RETURN cannot have a parameter in function with OUT parameters" + where);
                x.k = pl_step::kind::return_value;
                if (!bind(m_pl.out, *returns, x.value))
                    return false;
                break;
            }
            if (returns)
            {
                // A function's: its value, none in one returning void.
                const bool is_void = returns->oid == void_type_oid;
                if (w.empty() && !is_void)
                    return fail("42601", "missing expression at or near \";\"" + where);
                if (!w.empty() && is_void)
                    return fail("42804", "RETURN cannot have a parameter in function returning void" + where);
                x.k = is_void ? pl_step::kind::return_null : pl_step::kind::return_value;
                if (!is_void && !bind(st.text, *returns, x.value))
                    return false;
                break;
            }
            if (w.empty())
                return fail("42601", "missing expression at or near \";\"" + where);
            x.k = w == "new" ? pl_step::kind::return_new : w == "old" ? pl_step::kind::return_old
                                                                      : pl_step::kind::return_null;
            break;
        }
        case K::raise:
            x.k = pl_step::kind::raise;
            x.level = st.level;
            x.format = st.format;
            x.sqlstate = st.condition.size() == 5 && pl_condition_state(st.condition).empty()
                             ? st.condition
                             : pl_condition_state(st.condition);
            // The format's arguments in their own types, which their output functions write (a boolean t), not cast
            // to text (true); a literal of no type of its own reads as text.
            for (const std::string& a : st.args)
            {
                program& p = x.args.emplace_back();
                if (!bind(a, std::nullopt, p))
                    return false;
                if ((p.type.oid == types::unknown || p.type.oid == 0) && !bind(a, text, p = program{}))
                    return false;
            }
            for (const auto& [name, v] : st.options)
                if (!bind(v, text, x.options.emplace_back(name, program{}).second))
                    return false;
            break;
        case K::assert_:
            x.k = pl_step::kind::assert_;
            if (!bind(st.text, boolean, x.branches.emplace_back().first))
                return false;
            for (const std::string& a : st.args)
                if (!bind(a, text, x.args.emplace_back()))
                    return false;
            break;
        case K::perform:
            x.k = pl_step::kind::perform;
            if (!bind("(SELECT count(*) FROM (" + st.text + ") AS pl_perform)", int8, x.value))
                return false;
            break;
        case K::select_into:
        {
            // The query's columns, each target taking its own from the first row.
            std::vector<ast::statement_ptr> stmts;
            ast::parse_error pe;
            std::unique_ptr<query> bq;
            bind_error be;
            if (!ast::parse(st.text, stmts, pe) || stmts.size() != 1)
                return fail(pe.sqlstate.empty() ? "42601" : pe.sqlstate, pe.message + where);
            if (!db::bind(*stmts[0], cx, bq, be))
                return fail(be.sqlstate, be.message + where);
            size_t n = 0;
            for (const target_entry& te : bq->targets)
                n += !te.junk;
            std::string names;
            for (size_t i = 1; i <= n; ++i)
                names += (i > 1 ? ", c" : "c") + std::to_string(i);
            x.k = pl_step::kind::into;
            // INTO a record: its fields, the query's columns for a RECORD variable.
            std::vector<size_t> slots;
            const pl_frame::record* rec = nullptr;
            bind_error tbe;
            if (!pl_targets(frame, st.targets, slots, rec, tbe))
                return fail(tbe.sqlstate, tbe.message + where);
            if (rec && !rec->row_type)
            {
                std::vector<std::string> cn;
                std::vector<type_ref> ct;
                for (const target_entry& te : bq->targets)
                    if (!te.junk)
                    {
                        cn.push_back(te.name);
                        ct.push_back(te.e->type.oid == types::unknown ? text : te.e->type);
                    }
                bool changed = false;
                pl_shape(frame, rec->name, cn, ct, changed);
                rec = frame.record_of(st.targets[0]);
                slots.clear();
                for (size_t i = rec->first; i < rec->first + rec->count; ++i)
                    slots.push_back(i);
            }
            for (size_t i = 0; i < slots.size(); ++i)
            {
                const uint32_t at = static_cast<uint32_t>(slots[i]);
                const std::string col = i < n ? "pl_into.c" + std::to_string(i + 1) : std::string("NULL");
                auto& [slot, p] = x.into.emplace_back(at, program{});
                if (!bind("(SELECT " + col + " FROM (" + st.text + ") AS pl_into(" + names + ") LIMIT 1)",
                          frame.slots[at].type, p))
                    return false;
            }
            if (!bind("EXISTS (" + st.text + ")", boolean, x.found.emplace()))
                return false;
            if (st.strict &&
                !bind("(SELECT count(*) FROM (SELECT 1 FROM (" + st.text + ") AS pl_a LIMIT 2) AS pl_b)", int8,
                      x.strict_count.emplace()))
                return false;
            break;
        }
        case K::sql:
            if (!returns || !transaction_end(st.text))
                return fail("0A000", "a statement in a BEFORE ROW trigger's function" + where);
            // A function's COMMIT or ROLLBACK: a query never ends its transaction.
            x.k = pl_step::kind::raise;
            x.level = "exception";
            x.sqlstate = "2D000";
            x.format = "invalid transaction termination";
            break;
        }
        x.line = st.line;
        x.what = pl_stmt_name(st.k);
        if (st.k == K::perform || st.k == K::select_into || st.k == K::return_query)
            x.query = st.text;
        else if (!folds.empty())
            x.folds = st.k == K::assign ? pl_expr_line("PL/pgSQL assignment", st.lead + folds)
                                        : pl_expr_line("PL/pgSQL expression", folds);
        guard.ok = true;
        out.push_back(std::move(x));
    }
    return true;
}

void planner::pl_place(const pl_stmt* st, uint32_t line)
{
    if (m_pl.label.empty() || std::exchange(m_pl.placed, true))
        return;
    using K = pl_stmt::kind;
    const bool sql = st && (st->k == K::perform || st->k == K::select_into || st->k == K::return_query);
    db_error e;
    e.position = m_err.internal_query.empty() ? 0 : m_err.position;
    e.internal_query = e.position ? m_err.internal_query : std::string();
    e.context = m_err.context;
    if (e.position && st && st->k == K::assign && e.internal_query == st->text)
    {
        // Postgres plans an assignment whole, so its QUERY is "x := value".
        e.internal_query = st->lead + st->text;
        e.position += static_cast<uint32_t>(st->lead.size());
    }
    else if (e.position && sql && e.internal_query != st->text)
    {
        // A statement's query is planned inside a wrapper; its position counts in the statement.
        const size_t off = e.internal_query.find(st->text);
        const bool inside = off != std::string::npos && e.position > off && e.position <= off + st->text.size();
        e.position = inside ? e.position - static_cast<uint32_t>(off) : 0;
        e.internal_query = inside ? st->text : std::string();
    }
    pl_add_context(e, m_pl.label, line, st ? pl_stmt_name(st->k) : "during statement block local variable initialization",
                   sql ? std::string_view(st->text) : std::string_view());
    m_err.position = e.position;
    m_err.internal_query = std::move(e.internal_query);
    m_err.context = std::move(e.context);
}

bool planner::return_query(const std::string& text, const bind_context& cx, const std::string& where, pl_step& x,
                           const std::function<bool(const std::string&, std::optional<type_ref>, program&)>& bind)
{
    std::vector<ast::statement_ptr> stmts;
    ast::parse_error pe;
    std::unique_ptr<query> bq;
    bind_error be;
    if (!ast::parse(text, stmts, pe) || stmts.size() != 1)
        return fail(pe.sqlstate.empty() ? "42601" : pe.sqlstate, pe.message + where);
    if (!db::bind(*stmts[0], cx, bq, be))
        return fail(be.sqlstate, be.message + where);
    std::vector<type_ref> got, want;
    for (const target_entry& te : bq->targets)
        if (!te.junk)
            got.push_back(te.e->type.oid == types::unknown ? type_ref{types::text, -1} : te.e->type);
    const type_ref elem = *m_pl.elem;
    const bool row = is_row_type(elem.oid);
    if (!row)
        want.push_back(elem);
    else if (elem.oid == types::record)
        want = m_pl.out_types;
    else if (const auto sh = composite_of(elem.oid))
        want = sh->types;
    // Postgres' convert_tuples_by_position: the same count of columns, each of the expected type.
    const auto mismatch = [&](std::string detail) {
        fail("42804", "structure of query does not match function result type" + where);
        m_err.detail = std::move(detail);
        return false;
    };
    if (got.size() != want.size())
        return mismatch("Number of returned columns (" + std::to_string(got.size()) +
                        ") does not match expected column count (" + std::to_string(want.size()) + ").");
    for (size_t i = 0; i < got.size(); ++i)
        if (got[i].oid != want[i].oid)
            return mismatch("Returned type " + format_type(got[i].oid, -1) + " does not match expected type " +
                            format_type(want[i].oid, -1) + " in column " + std::to_string(i + 1) + ".");
    std::string cols, vals;
    for (size_t i = 1; i <= got.size(); ++i)
    {
        cols += (i > 1 ? ", c" : "c") + std::to_string(i);
        vals += (i > 1 ? ", pl_q.c" : "pl_q.c") + std::to_string(i);
    }
    std::string value = vals;
    if (row && elem.oid == types::record)
        value = "ROW(" + vals + ")";
    else if (row)
        value = "CAST(ROW(" + vals + ") AS " + format_type(*cx.catalog, elem.oid, elem.typmod, cx.search_path) + ")";
    const type_info* ti = type_of(elem.oid);
    x.k = pl_step::kind::return_query;
    return bind("ARRAY(SELECT " + value + " FROM (" + text + ") AS pl_q(" + cols + "))",
                type_ref{ti ? ti->array : types::text, -1}, x.value);
}

bool planner::plan_routine(const query& q, const layout& outer, node_ptr& out, double& rows)
{
    const function_desc& f = *q.routine;
    node_ptr child;
    m_routine_frame = &q;
    const bool planned = plan_query(q, outer, child, rows);
    m_routine_frame = nullptr;
    if (!planned)
        return false;
    // A call inside the function's own body runs that body again over its own frame.
    if (const auto it = m_routines.find(f.id); it != m_routines.end())
    {
        auto n = make<routine_node>();
        n->name = f.name;
        n->same = it->second;
        n->out = {q.routine_result};
        n->rows = 1;
        n->width = width_of(n->out);
        n->children.push_back(std::move(child));
        rows = 1;
        out = std::move(n);
        return true;
    }
    pl_block blk;
    db_error pe;
    if (!parse_plpgsql(f.body, blk, pe))
        return fail(pe.sqlstate, pe.message);
    // A function of OUT parameters returns them: their one value, or a record of several.
    std::string out_value;
    std::vector<type_ref> out_types;
    size_t outs = 0;
    for (size_t i = 0, pos = 0; i < f.args.size(); ++i)
    {
        const function_desc::arg& a = f.args[i];
        ++pos;
        if (a.mode != 'o' && a.mode != 'b' && a.mode != 't')
            continue;
        out_value += (outs++ ? ", " : "") + (a.name.empty() ? "$" + std::to_string(pos) : quote_identifier(a.name));
        out_types.push_back(a.type);
    }
    if (outs > 1)
        out_value = "ROW(" + out_value + ")";
    // Its set's rows are values of the type its result is an array of.
    type_ref elem{};
    if (f.returns_set)
    {
        const type_info* ti = type_of(q.routine_result.oid);
        elem = {ti ? ti->element : types::text, -1};
    }
    // Past its last statement a function of OUT parameters returns them, as RETURN alone does.
    if (outs && !f.returns_set)
    {
        pl_stmt end;
        end.k = pl_stmt::kind::return_;
        end.line = blk.line;
        blk.body.push_back(std::move(end));
    }
    // The frame: the query's columns (the arguments, FOUND, the variables) in order, each read as the outer row's.
    auto n = make<routine_node>();
    n->pl.set = f.returns_set;
    n->pl.elem = elem;
    n->name = f.name;
    n->pl.line = blk.line;
    n->pl.label = f.name + "(";
    for (const function_desc::arg& a : f.args)
        if (a.mode != 'o' && a.mode != 't')
            n->pl.label += (n->pl.label.back() == '(' ? "" : ",") + format_type(a.type.oid, -1);
    n->pl.label += ")";
    // The variables' slots as the call's frame declared them, then the fields of %ROWTYPE variables and of RECORD
    // variables, and the loops' variables, which the frame's row leaves NULL.
    pl_frame frame;
    const range_entry& re = q.rtable[0];
    const size_t vars = blk.vars.size();
    for (size_t i = 0; i + vars < re.names.size(); ++i)
        frame.slots.push_back({"", re.names[i], re.types[i]});
    n->pl.vars_first = static_cast<uint32_t>(frame.slots.size());
    if (bind_error dbe; !declare_vars(blk, *m_o.bind, frame, dbe))
        return fail(dbe.sqlstate, dbe.message);
    bind_context cx = *m_o.bind;
    cx.frame = &frame;
    // Each slot a column of the outer row, a record's fields also of the relation the record is.
    const auto frame_layout = [&frame] {
        layout l;
        for (size_t i = 0; i < frame.slots.size(); ++i)
            l.outer[{1, 0, static_cast<uint16_t>(i + 1)}] = static_cast<uint16_t>(i);
        uint16_t rte = 1;
        for (const pl_frame::record& r : frame.records)
        {
            for (size_t j = 0; r.shaped && j < r.count; ++j)
                l.outer[{1, rte, static_cast<uint16_t>(j + 1)}] = static_cast<uint16_t>(r.first + j);
            ++rte;
        }
        return l;
    };
    m_routines[f.id] = n.get();
    const pl_scope body_scope(*this, n->pl.label);
    const type_ref* elem_was = std::exchange(m_pl.elem, f.returns_set ? &n->pl.elem : nullptr);
    std::string out_was = std::exchange(m_pl.out, out_value);
    m_pl.out_types = std::move(out_types);
    const auto bind = [&](const std::string& text, std::optional<type_ref> want, program& p) -> bool {
        bound::expr_ptr e;
        bind_error be;
        if (!bind_body_expression(text, frame, n->pl.vars_first - 1, f.name, f.volatility == 'v', *m_o.bind, want, e,
                                  be))
        {
            fail(be.sqlstate, be.message);
            m_err.detail = be.detail;
            m_err.hint = be.hint;
            // The position counts in "SELECT <text>"; Postgres shows the expression as the error's QUERY.
            if (be.position > 7)
            {
                m_err.position = be.position - 7;
                m_err.internal_query = text;
            }
            return false;
        }
        const bool ok = pl_compile(*e, frame_layout(), text, p);
        m_kept.push_back(std::move(e));
        return ok;
    };
    bool ok = true;
    std::string init_folds;
    m_pl.folds = &init_folds;
    for (size_t i = 0; ok && i < vars; ++i)
    {
        const pl_var& v = blk.vars[i];
        n->pl.var_names.push_back(v.name);
        n->pl.var_not_null.push_back(v.not_null);
        auto& init = n->pl.var_init.emplace_back();
        if (v.init)
            ok = bind(*v.init, frame.slots[n->pl.vars_first + i].type, init.emplace());
    }
    m_pl.folds = nullptr;
    if (!ok)
        pl_place(nullptr, blk.line);
    else if (!init_folds.empty())
        n->pl.init_folds = pl_expr_line("PL/pgSQL expression", init_folds);
    ok = ok && pl_steps(blk.body, frame, cx, bind, n->pl.body, {}, &q.routine_result);
    m_pl.elem = elem_was;
    m_pl.out = std::move(out_was);
    m_routines.erase(f.id);
    if (!ok)
        return false;
    for (const pl_frame::slot& s : frame.slots)
        n->pl.frame.push_back(s.type);
    n->pl.frame.push_back(q.routine_result);
    n->out = {q.routine_result};
    n->rows = 1;
    n->width = width_of(n->out);
    n->children.push_back(std::move(child));
    rows = 1;
    out = std::move(n);
    return true;
}

bool planner::plan_dml(const query& q, node_ptr& out)
{
    const range_entry& t0 = q.rtable[q.result_rte];
    if (t0.rel->k == relation_desc::kind::partitioned)
        return q.cmd == query::command::insert ? plan_routed_insert(q, out) : plan_leaf_changes(q, out);
    return plan_dml_as(q, *t0.rel, -1, out);
}

// Whether a partitioned table's key, at this level or one below, reads table column `c`.
static bool keys_column(const partition_router::level& l, uint16_t c)
{
    if (std::find(l.key.begin(), l.key.end(), c) != l.key.end() ||
        std::find(l.reads.begin(), l.reads.end(), c) != l.reads.end())
        return true;
    for (const auto& p : l.parts)
        if (p.sub && keys_column(*p.sub, c))
            return true;
    return false;
}

bool planner::plan_leaf_changes(const query& q, node_ptr& out)
{
    const range_entry& target = q.rtable[q.result_rte];
    const relation_desc& r = *target.rel;
    // An UPDATE whose SET reaches the key may move rows: the table's routed insert takes them, and refuses those that
    // leave the bound of a table that is itself a partition.
    std::shared_ptr<modify_node> move;
    if (q.cmd == query::command::update)
    {
        auto router = partition_router::build(*m_o.bind->catalog, r, m_o.time_zone);
        bool keyed = r.partition_of != 0;
        for (const auto& [col, v] : q.set)
            keyed = keyed || keys_column(router->top(), col);
        if (keyed)
        {
            move = make<modify_node>(node_kind::insert);
            move->label = " on " + r.name;
            for (const column_desc& c : r.columns)
                move->table.columns.push_back(c.type);
            move->table.relation = r.name;
            if (!route_leaves(r, *move, nullptr))
                return false;
        }
    }
    auto ap = make<append_node>();
    for (const target_entry& t : q.returning)
        ap->out.push_back(t.e->type);
    m_leaf_oids.clear();
    if (move)
        for (const auto& l : move->router->leaves())
            m_leaf_oids.push_back(l.rel->id);
    for (size_t i = 0; i < target.inh_children.size(); ++i)
    {
        m_leaf_rte = q.result_rte;
        m_leaf = static_cast<int>(i);
        m_leaf_pruned = false;
        node_ptr n;
        const uint16_t c = target.inh_children[i];
        const bool ok = plan_dml_as(q, *q.rtable[c].rel, c, n);
        m_leaf_rte = m_leaf = -1;
        if (!ok)
            return false;
        if (m_leaf_pruned)
            continue;
        if (move)
        {
            auto& lm = static_cast<modify_node&>(*n);
            lm.move = move;
            lm.move_map = target.inh_maps[i];
            const auto& ls = move->router->leaves();
            for (size_t j = 0; j < ls.size(); ++j)
                if (ls[j].rel->id == q.rtable[c].rel->id)
                    lm.move_leaf = static_cast<int>(j);
        }
        ap->out = n->out;
        ap->children.push_back(std::move(n));
    }
    if (ap->children.size() == 1)
        out = std::move(ap->children[0]);
    else
        out = std::move(ap);
    return true;
}

bool planner::plan_routed_insert(const query& q, node_ptr& out)
{
    const range_entry& target = q.rtable[q.result_rte];
    const relation_desc& r = *target.rel;
    (r.temporary ? m_root.writes_temp : m_root.writes) = true;
    auto m = make<modify_node>(node_kind::insert);
    m->label = " on " + r.name + (target.alias != r.name ? " " + target.alias : "");
    for (const column_desc& c : r.columns)
        m->table.columns.push_back(c.type);
    m->table.relation = r.name;
    // Every column of the table over the source's: a given one read, the others their default, or NULL.
    for (auto& d : m_defaults)
        if (d)
            m_kept.push_back(std::move(d));
    m_defaults.clear();
    m_defaults.resize(r.columns.size());
    std::vector<int> given(r.columns.size(), -1);
    for (size_t i = 0; i < q.insert_columns.size(); ++i)
        given[q.insert_columns[i]] = static_cast<int>(i);
    const layout none;
    for (size_t i = 0; i < r.columns.size(); ++i)
        if (!r.columns[i].dropped && default_of(r.columns[i]) &&
            !bind_text(*default_of(r.columns[i]), r, r.columns[i].type, m_defaults[i]))
            return false;
    m_dml = &q;
    node_ptr src;
    double rows = 0;
    const bool ok = plan_query(q, none, src, rows);
    m_dml = nullptr;
    if (!ok)
        return false;
    constexpr uint16_t source = UINT16_MAX;
    layout sl;
    for (size_t i = 0; i < q.insert_columns.size(); ++i)
        sl.cols[{source, static_cast<uint16_t>(i + 1)}] = static_cast<uint16_t>(i);
    auto pr = make<project_node>();
    for (size_t i = 0; i < r.columns.size(); ++i)
    {
        program p;
        if (given[i] >= 0)
        {
            bound::column c;
            c.rte = source;
            c.attno = static_cast<uint16_t>(given[i] + 1);
            c.type = src->out[static_cast<size_t>(given[i])];
            if (!compile(c, sl, p))
                return false;
        }
        else if (m_defaults[i])
        {
            if (!compile(*m_defaults[i], none, p))
                return false;
        }
        else
        {
            bound::constant null;
            null.null = true;
            null.type = r.columns[i].type;
            if (!compile(null, none, p))
                return false;
        }
        pr->exprs.push_back(std::move(p));
        pr->out.push_back(r.columns[i].type);
    }
    pr->rows = rows;
    pr->children.push_back(std::move(src));
    m->children.push_back(std::move(pr));
    m->rows = rows;
    if (!route_leaves(r, *m, &q))
        return false;
    for (const target_entry& t : q.returning)
        m->out.push_back(t.e->type);
    m->width = width_of(m->out);
    out = std::move(m);
    return true;
}

// The rows a partition takes, ExecPartitionCheck's: its bound and those of the tables above it, over its own row.
bool planner::partition_bound(const relation_desc& r, program& out)
{
    const catalog_view& cat = *m_o.bind->catalog;
    std::string cond;
    for (const relation_desc* at = &r; at->partition_of;)
    {
        const relation_desc* up = cat.relation(at->partition_of);
        if (!up)
            return fail("XX000", "the table relation \"" + at->name + "\" is a partition of is gone");
        cond += (cond.empty() ? "" : " AND ") + ("(" + bound_condition(cat, *up, at->bound, at->id) + ")");
        at = up;
    }
    layout own;
    for (size_t i = 0; i < r.columns.size(); ++i)
        own.cols[{0, static_cast<uint16_t>(i + 1)}] = static_cast<uint16_t>(i);
    bound::expr_ptr e;
    return bind_text(cond, r, type_ref{types::bool_, -1}, e) && compile(*e, own, out);
}

// A row written into a partition by name, or changed there by a BEFORE trigger after routing, must still be one of it.
bool planner::partition_check(const relation_desc& r, target_table& t, uint8_t paths)
{
    if (!r.partition_of)
        return true;
    target_table::check ck;
    if (!partition_bound(r, ck.expr))
        return false;
    ck.name = r.name;
    ck.partition = true;
    ck.paths = paths;
    t.checks.push_back(std::move(ck));
    return true;
}

bool planner::route_leaves(const relation_desc& r, modify_node& m, const query* qp)
{
    m.router = partition_router::build(*m_o.bind->catalog, r, m_o.time_zone);
    if (!m.router->expressions().empty())
    {
        layout row;
        for (size_t i = 0; i < r.columns.size(); ++i)
            row.cols[{0, static_cast<uint16_t>(i + 1)}] = static_cast<uint16_t>(i);
        for (const partition_router::key_expression& x : m.router->expressions())
        {
            bound::expr_ptr e;
            program p;
            if (!bind_text(x.sql, r, std::nullopt, e) || !compile(*e, row, p))
                return false;
            m.key_exprs.push_back(std::move(p));
        }
    }
    // A routed table that is itself a partition takes only the rows of its own bound.
    if (r.partition_of)
    {
        m.bound.emplace();
        if (!partition_bound(r, *m.bound))
            return false;
        m.table.dropped.clear();
        for (const column_desc& c : r.columns)
            m.table.dropped.push_back(c.dropped);
    }
    for (const partition_router::leaf& l : m.router->leaves())
    {
        const relation_desc& lr = *l.rel;
        auto lm = make<modify_node>(node_kind::insert);
        if (!make_target(lr, lm->table) || !row_triggers(lr, nullptr, node_kind::insert, *lm) ||
            !published_identity(lr, node_kind::insert) || (!lm->before_row.empty() && !partition_check(lr, lm->table, 1)))
            return false;
        lm->label = " on " + lr.name;
        for (size_t c = 0; c < lr.columns.size(); ++c)
            lm->columns.push_back(static_cast<uint16_t>(c));
        lm->defaults.resize(lr.columns.size());
        m.leaf_maps.push_back(l.from_parent);
        if (!qp)
        {
            m.leaves.push_back(std::move(lm));
            continue;
        }
        const query& q = *qp;
        // The table's row as the leaf holds it: RETURNING and the table's row security read it.
        layout row;
        for (size_t k = 0; k < r.columns.size(); ++k)
            if (l.from_parent[k] >= 0)
                row.cols[{q.result_rte, static_cast<uint16_t>(k + 1)}] = static_cast<uint16_t>(l.from_parent[k]);
        std::vector<target_table::check> first;
        for (const auto& pc : q.policy_checks)
        {
            if (pc.w == query::policy_check::when::conflict_existing)
                continue;
            target_table::check ck;
            if (!pc.cond || !compile(*pc.cond, row, ck.expr))
                return fail("XX000", "a policy of table \"" + pc.relation + "\" does not compile");
            ck.name = pc.relation;
            ck.rls = true;
            ck.policy = pc.policy;
            ck.paths = pc.w == query::policy_check::when::row ? 1 : 2;
            first.push_back(std::move(ck));
        }
        lm->table.checks.insert(lm->table.checks.begin(), std::make_move_iterator(first.begin()),
                                std::make_move_iterator(first.end()));
        for (const target_entry& t : q.returning)
        {
            program p;
            if (!compile_leaf(*t.e, q, lr.id, row, p))
                return false;
            lm->out.push_back(p.type);
            lm->returning.push_back(std::move(p));
        }
        if (q.on_conflict && !conflict_on_leaf(r, l, row, q, *lm))
            return false;
        lm->width = width_of(lm->out);
        m.leaves.push_back(std::move(lm));
    }
    return true;
}

bool planner::conflict_on_leaf(const relation_desc& r, const partition_router::leaf& l, const layout& row, const query& q,
                               modify_node& lm)
{
    const relation_desc& lr = *l.rel;
    const conflict_clause& cc = *q.on_conflict;
    const layout none;
    modify_node::conflict c;
    oid primary = 0;
    for (const index_desc& x : r.indexes)
        if (x.primary)
            primary = x.id;
    for (size_t ai = 0; ai < cc.arbiters.size(); ++ai)
    {
        const int a = cc.arbiters[ai];
        std::vector<program> guard;
        if (ai < cc.guards.size())
            for (const bound::expr_ptr& g : cc.guards[ai])
            {
                program p;
                if (!compile(*g, none, p))
                    return false;
                guard.push_back(std::move(p));
            }
        // The table's arbiter is, in the leaf, the index attached to it (pg_inherits), as ExecInitPartitionInfo maps it.
        const oid want = a < 0 || static_cast<size_t>(a) >= r.indexes.size() ? primary : r.indexes[static_cast<size_t>(a)].id;
        for (const constraint_desc& k : r.constraints)
            if (k.index == want && k.deferrable)
                return fail("55000", "ON CONFLICT does not support deferrable unique constraints/exclusion constraints as "
                                     "arbiters");
        const index_desc* li = nullptr;
        for (const index_desc& x : lr.indexes)
            if (want && x.parent == want)
                li = &x;
        if (!li)
            return fail("XX000", "partition \"" + lr.name + "\" has no index attached to the arbiter of ON CONFLICT");
        if (li->primary)
        {
            c.indexes.push_back(-1);
            c.guards.push_back(std::move(guard));
            continue;
        }
        for (size_t x = 0; x < lm.table.indexes.size(); ++x)
            if (lm.table.indexes[x].tree == li->tree)
            {
                c.indexes.push_back(static_cast<int>(x));
                c.guards.push_back(guard);
            }
    }
    c.do_update = cc.do_update;
    c.do_select = cc.do_select;
    if (cc.lock)
        c.lock = *cc.lock == ast::locking::strength::update          ? row_mode::update
                 : *cc.lock == ast::locking::strength::no_key_update ? row_mode::no_key_update
                 : *cc.lock == ast::locking::strength::share         ? row_mode::share
                                                                     : row_mode::key_share;
    // The existing row as the leaf holds it, then EXCLUDED's: the leaf's row the insert proposed.
    layout both = row;
    for (size_t i = 0; i < r.columns.size(); ++i)
        if (l.from_parent[i] >= 0)
            both.cols[{cc.excluded, static_cast<uint16_t>(i + 1)}] =
                static_cast<uint16_t>(lr.columns.size() + static_cast<size_t>(l.from_parent[i]));
    for (const auto& [col, v] : cc.set)
    {
        program p;
        if (!compile(*v, both, p))
            return false;
        c.set.emplace_back(static_cast<uint16_t>(l.from_parent[col]), std::move(p));
    }
    if (cc.where)
    {
        program p;
        if (!compile(*cc.where, both, p))
            return false;
        c.where = std::move(p);
    }
    for (const auto& pc : q.policy_checks)
        if (pc.w == query::policy_check::when::conflict_existing)
        {
            target_table::check ck;
            if (!pc.cond || !compile(*pc.cond, both, ck.expr))
                return fail("XX000", "a policy of table \"" + pc.relation + "\" does not compile");
            ck.name = pc.relation;
            ck.rls = true;
            ck.policy = pc.policy;
            c.existing.push_back(std::move(ck));
        }
    lm.on_conflict = std::move(c);
    if (!cc.do_update)
        return true;
    // The row DO UPDATE makes stays in the leaf: its bound and its tables' above it, over the leaf's columns.
    target_table::check ck;
    if (!partition_bound(lr, ck.expr))
        return false;
    ck.name = lr.name;
    ck.stays = true;
    ck.paths = 2;
    lm.table.checks.push_back(std::move(ck));
    return true;
}

bool planner::plan_dml_as(const query& q, const relation_desc& r, int leaf_rte, node_ptr& out)
{
    const range_entry& target = q.rtable[q.result_rte];
    // A leaf's change reads the table's columns where the leaf has them; its key and row are the leaf's own.
    const std::vector<int16_t>* map = leaf_rte >= 0 ? &target.inh_maps[static_cast<size_t>(m_leaf)] : nullptr;
    const size_t ncols = map ? map->size() : r.columns.size();
    const auto at = [&](size_t k) { return map ? static_cast<int>((*map)[k]) : static_cast<int>(k); };
    const uint16_t src_rte = leaf_rte >= 0 ? static_cast<uint16_t>(leaf_rte) : q.result_rte;
    if (r.k != relation_desc::kind::table && r.k != relation_desc::kind::materialized_view)
        return fail("42809", "cannot change relation \"" + r.name + "\"");
    (r.temporary ? m_root.writes_temp : m_root.writes) = true;
    const node_kind k = q.cmd == query::command::insert   ? node_kind::insert
                        : q.cmd == query::command::update ? node_kind::update
                                                          : node_kind::delete_;
    auto m = make<modify_node>(k);
    if (!make_target(r, m->table) || !row_triggers(r, &q, k, *m) || !published_identity(r, k) ||
        (leaf_rte < 0 && k != node_kind::delete_ && !partition_check(r, m->table)))
        return false;
    m->label = " on " + r.name + (target.alias != r.name && !target.through_view ? " " + target.alias : "");
    // Row security's checks of the new row, before the table's own: the row inserted or updated, and the one an ON
    // CONFLICT DO UPDATE makes.
    {
        layout own;
        for (size_t i = 0; i < ncols; ++i)
            if (at(i) >= 0)
                own.cols[{q.result_rte, static_cast<uint16_t>(i + 1)}] = static_cast<uint16_t>(at(i));
        std::vector<target_table::check> first;
        for (const auto& pc : q.policy_checks)
        {
            if (pc.w == query::policy_check::when::conflict_existing)
                continue;
            target_table::check ck;
            if (!pc.cond || !compile(*pc.cond, own, ck.expr))
                return fail("XX000", "a policy of table \"" + pc.relation + "\" does not compile");
            ck.name = pc.relation;
            ck.rls = true;
            ck.policy = pc.policy;
            ck.paths = pc.w == query::policy_check::when::row ? 1 : 2;
            first.push_back(std::move(ck));
        }
        m->table.checks.insert(m->table.checks.begin(), std::make_move_iterator(first.begin()),
                               std::make_move_iterator(first.end()));
    }
    // A view's WITH CHECK OPTION: its condition over the new row, after the table's own checks.
    if (!q.view_checks.empty())
    {
        layout own;
        for (size_t i = 0; i < r.columns.size(); ++i)
            own.cols[{0, static_cast<uint16_t>(i + 1)}] = static_cast<uint16_t>(i);
        for (const auto& [view, cond] : q.view_checks)
        {
            target_table::check ck;
            if (!cond || !compile(*cond, own, ck.expr))
                return fail("XX000", "the check option of view \"" + view + "\" does not compile");
            ck.name = view;
            ck.view = view;
            m->table.checks.push_back(std::move(ck));
        }
    }
    // A row of the table as RETURNING, the recheck and ON CONFLICT read it: the target's columns at their places.
    layout row;
    for (size_t i = 0; i < ncols; ++i)
        if (at(i) >= 0)
            row.cols[{q.result_rte, static_cast<uint16_t>(i + 1)}] = static_cast<uint16_t>(at(i));
    const layout none;
    if (q.cmd == query::command::insert)
    {
        // The columns' defaults, for those not given and for DEFAULT in VALUES.
        for (auto& d : m_defaults)
            if (d)
                m_kept.push_back(std::move(d));
        m_defaults.clear();
        m_defaults.resize(r.columns.size());
        m->defaults.resize(r.columns.size());
        // A column the rows give needs its default only for a DEFAULT among them.
        std::vector<bool> given(r.columns.size(), false), defaulted(r.columns.size(), false);
        for (const uint16_t c : q.insert_columns)
            given[c] = true;
        for (const uint16_t rte : q.from.items)
            for (const auto& row : q.rtable[rte].values)
                for (size_t i = 0; i < row.size() && i < q.insert_columns.size(); ++i)
                    if (row[i]->k == bound::kind::default_)
                        defaulted[q.insert_columns[i]] = true;
        for (size_t i = 0; i < r.columns.size(); ++i)
        {
            const column_desc& c = r.columns[i];
            if (c.dropped || !default_of(c) || (given[i] && !defaulted[i]))
                continue;
            program p;
            if (!bind_text(*default_of(c), r, c.type, m_defaults[i]) || !compile(*m_defaults[i], none, p))
                return false;
            m->defaults[i] = std::move(p);
        }
        // The source is the query's own FROM (VALUES or a subquery) and its targets.
        m_dml = &q;
        node_ptr src;
        double rows = 0;
        const bool ok = plan_query(q, none, src, rows);
        m_dml = nullptr;
        if (!ok)
            return false;
        m->columns = q.insert_columns;
        m->rows = rows;
        m->children.push_back(std::move(src));
        if (q.on_conflict)
        {
            const conflict_clause& cc = *q.on_conflict;
            modify_node::conflict c;
            // The binder names the arbiters among the relation's indexes; the target's leave the primary key out.
            for (size_t ai = 0; ai < cc.arbiters.size(); ++ai)
            {
                const int a = cc.arbiters[ai];
                std::vector<program> guard;
                if (ai < cc.guards.size())
                    for (const bound::expr_ptr& g : cc.guards[ai])
                    {
                        program p;
                        if (!compile(*g, none, p))
                            return false;
                        guard.push_back(std::move(p));
                    }
                if (a < 0 || static_cast<size_t>(a) >= r.indexes.size())
                {
                    c.indexes.push_back(-1);
                    c.guards.push_back(std::move(guard));
                    continue;
                }
                const index_desc& ix = r.indexes[static_cast<size_t>(a)];
                for (const constraint_desc& k : r.constraints)
                    if (k.index == ix.id && k.deferrable)
                        return fail("55000", "ON CONFLICT does not support deferrable unique constraints/exclusion "
                                             "constraints as arbiters");
                for (size_t x = 0; x < m->table.indexes.size(); ++x)
                    if (m->table.indexes[x].tree == ix.tree)
                    {
                        c.indexes.push_back(static_cast<int>(x));
                        c.guards.push_back(guard);
                    }
            }
            c.do_update = cc.do_update;
            c.do_select = cc.do_select;
            if (cc.lock)
                c.lock = *cc.lock == ast::locking::strength::update          ? row_mode::update
                         : *cc.lock == ast::locking::strength::no_key_update ? row_mode::no_key_update
                         : *cc.lock == ast::locking::strength::share         ? row_mode::share
                                                                             : row_mode::key_share;
            m->details.push_back(std::string("Conflict Resolution: ") +
                                 (cc.do_update ? "UPDATE" : cc.do_select ? "SELECT" : "NOTHING") +
                                 (!cc.lock ? ""
                                  : *cc.lock == ast::locking::strength::update        ? " FOR UPDATE"
                                  : *cc.lock == ast::locking::strength::no_key_update ? " FOR NO KEY UPDATE"
                                  : *cc.lock == ast::locking::strength::share         ? " FOR SHARE"
                                                                                      : " FOR KEY SHARE"));
            if (!cc.untargeted)
            {
                std::string names;
                for (const int a : cc.arbiters)
                    for (size_t i = 0; i < r.indexes.size(); ++i)
                        if (a < 0 ? r.indexes[i].primary : i == static_cast<size_t>(a))
                        {
                            names += (names.empty() ? "" : ", ") + r.indexes[i].name;
                            break;
                        }
                m->details.push_back("Conflict Arbiter Indexes: " + names);
            }
            if (cc.where)
                m->details.push_back("Conflict Filter: " + deparse(*cc.where, q));
            // The existing row, then EXCLUDED's: the row the insert proposed.
            layout both = row;
            for (size_t i = 0; i < r.columns.size(); ++i)
                both.cols[{cc.excluded, static_cast<uint16_t>(i + 1)}] = static_cast<uint16_t>(r.columns.size() + i);
            for (const auto& [col, v] : cc.set)
            {
                program p;
                if (!compile(*v, both, p))
                    return false;
                c.set.emplace_back(col, std::move(p));
            }
            if (cc.where)
            {
                program p;
                if (!compile(*cc.where, both, p))
                    return false;
                c.where = std::move(p);
            }
            for (const auto& pc : q.policy_checks)
                if (pc.w == query::policy_check::when::conflict_existing)
                {
                    target_table::check ck;
                    if (!pc.cond || !compile(*pc.cond, both, ck.expr))
                        return fail("XX000", "a policy of table \"" + pc.relation + "\" does not compile");
                    ck.name = pc.relation;
                    ck.rls = true;
                    ck.policy = pc.policy;
                    c.existing.push_back(std::move(ck));
                }
            m->on_conflict = std::move(c);
        }
    }
    else
    {
        m_rowid_rte = r.hidden_key ? q.result_rte : -1;
        rel_plan from;
        const bool ok = plan_from(q, none, from);
        m_rowid_rte = -1;
        if (!ok)
            return false;
        // A partition the conditions rule out changes nothing: plan_leaf_changes leaves it out.
        if (leaf_rte >= 0 && m_leaf_pruned)
            return true;
        // The child's places of the target's key and row.
        if (const index_desc* pk = r.primary())
            for (const int16_t a : pk->columns)
                m->key_from.push_back(from.l.cols.at({src_rte, static_cast<uint16_t>(a)}));
        else
            m->key_from.push_back(from.l.cols.at({src_rte, 0}));
        for (size_t i = 0; i < r.columns.size(); ++i)
            m->row_from.push_back(from.l.cols.at({src_rte, static_cast<uint16_t>(i + 1)}));
        for (const auto& [set_col, v] : q.set)
        {
            program p;
            const uint16_t col = static_cast<uint16_t>(at(set_col));
            const column_desc& c = r.columns[col];
            if (v->k != bound::kind::default_)
            {
                if (!compile(*v, from.l, p))
                    return false;
            }
            else if (default_of(c))
            {
                bound::expr_ptr d;
                if (!bind_text(*default_of(c), r, c.type, d) || !compile(*d, none, p))
                    return false;
            }
            else
            {
                bound::constant null;
                null.null = true;
                null.type = c.type;
                if (!compile(null, none, p))
                    return false;
            }
            m->set.emplace_back(col, std::move(p));
        }
        // READ COMMITTED tests a newer version of the row against the conditions on the target alone.
        std::vector<const bound::expr*> preds, mine;
        conjuncts(q.from.where.get(), preds);
        const std::set<uint16_t> self{q.result_rte};
        // A row's newer version keeps its row id, so a condition on ctid holds for it as it did.
        for (const bound::expr* p : preds)
            if (reads_only(*p, self) && !reads_row_id(*p))
                mine.push_back(p);
        if (!mine.empty())
        {
            program p;
            if (!compile_all(mine, row, p))
                return false;
            m->recheck = std::move(p);
        }
        m->rows = from.rows;
        m->children.push_back(std::move(from.n));
        for (const target_entry& t : q.returning)
            m->returning_joined = m->returning_joined || !reads_only(*t.e, self);
        if (m->returning_joined)
            for (const auto& [key, place] : from.l.cols)
                if (key.first != q.result_rte)
                    row.cols[key] = static_cast<uint16_t>(r.columns.size() + place);
    }
    for (const target_entry& t : q.returning)
    {
        if (reads_row_id(*t.e))
            return fail("0A000", "RETURNING ctid is not supported yet");
        program p;
        if (!compile_leaf(*t.e, q, r.id, row, p))
            return false;
        m->out.push_back(p.type);
        m->returning.push_back(std::move(p));
    }
    // A row moved to another leaf returns that leaf's tableoid, as Postgres returns it from the insert there.
    const range_entry& rt = q.rtable[q.result_rte];
    if (rt.tableoid_attno && m_leaf >= 0 &&
        std::any_of(q.returning.begin(), q.returning.end(),
                    [&](const target_entry& t) { return reads_column(*t.e, q.result_rte, rt.tableoid_attno); }))
        for (const oid leaf : m_leaf_oids)
        {
            std::vector<program> ps;
            for (const target_entry& t : q.returning)
            {
                program p;
                if (!compile_leaf(*t.e, q, leaf, row, p))
                    return false;
                ps.push_back(std::move(p));
            }
            m->returning_moved.emplace_back(leaf, std::move(ps));
        }
    m->width = width_of(m->out);
    out = std::move(m);
    return true;
}

bool planner::copy_from(const relation_desc& r, const std::vector<uint16_t>& cols, const copy_options& opts,
                        const bound::expr* where, node_ptr& out)
{
    const bool routed = r.k == relation_desc::kind::partitioned;
    if (r.k != relation_desc::kind::table && !routed)
        return fail("42809", "cannot copy to relation \"" + r.name + "\"");
    for (const uint16_t c : cols)
        if (r.columns[c].generated_sql)
        {
            fail("428C9", "column \"" + r.columns[c].name + "\" is a generated column");
            m_err.detail = "Generated columns cannot be used in COPY.";
            return false;
        }
    auto m = make<modify_node>(node_kind::insert);
    if (!routed && (!make_target(r, m->table) || !row_triggers(r, nullptr, node_kind::insert, *m) ||
                    !partition_check(r, m->table)))
        return false;
    m->label = " on " + r.name;
    m->copy = true;
    // The columns the data leaves out take their defaults, as an INSERT naming the others does.
    std::vector<bool> given(r.columns.size(), false);
    for (const uint16_t c : cols)
        given[c] = true;
    m->defaults.resize(r.columns.size());
    const layout none;
    for (size_t i = 0; i < r.columns.size(); ++i)
    {
        const column_desc& c = r.columns[i];
        if (given[i] || c.dropped || !default_of(c))
            continue;
        bound::expr_ptr d;
        program p;
        if (!bind_text(*default_of(c), r, c.type, d) || !compile(*d, none, p))
            return false;
        m->defaults[i] = std::move(p);
    }
    auto src = make<copy_source_node>();
    src->options = opts;
    src->relation = r.name;
    layout row;
    for (size_t i = 0; i < cols.size(); ++i)
    {
        const column_desc& c = r.columns[cols[i]];
        src->out.push_back(c.type);
        src->names.push_back(c.name);
        row.cols[{0, static_cast<uint16_t>(cols[i] + 1)}] = static_cast<uint16_t>(i);
        const domain_desc* d = c.domain && m_o.bind && m_o.bind->catalog ? m_o.bind->catalog->domain(c.domain) : nullptr;
        src->domain_not_null.push_back(d && d->not_null && d->base.oid == c.type.oid ? d->name : std::string());
        if (!d || d->base.oid != c.type.oid || d->base_domain)
            continue;
        layout value;
        value.cols[{0, 1}] = 0;
        for (const domain_desc::check& k : d->checks)
        {
            bound::expr_ptr e;
            bind_error be;
            if (!bind_expression(k.sql, domain_value_relation(*d), *m_o.bind, type_ref{types::bool_, -1}, e, be))
                return fail(be.sqlstate, "in domain \"" + d->name + "\": " + be.message);
            copy_source_node::domain_check ck{static_cast<uint16_t>(i), d->name, k.name, {}};
            if (!compile(*e, value, ck.expr))
                return false;
            src->domain_checks.push_back(std::move(ck));
        }
    }
    // FORCE_NOT_NULL and FORCE_NULL name columns of the data, as Postgres checks them.
    const auto per_column = [&](const std::vector<std::string>& names, std::vector<bool>& into, const char* what,
                                bool all) {
        into.assign(cols.size(), all);
        for (const std::string& n : names)
        {
            const auto it = std::find(src->names.begin(), src->names.end(), n);
            if (!r.column(n))
                return fail("42703", "column \"" + n + "\" of relation \"" + r.name + "\" does not exist");
            if (it == src->names.end())
                return fail("42P10", std::string(what) + " column \"" + n + "\" not referenced by COPY");
            into[static_cast<size_t>(it - src->names.begin())] = true;
        }
        return true;
    };
    if (!per_column(opts.force_not_null, src->force_not_null, "FORCE_NOT_NULL", opts.force_not_null_all) ||
        !per_column(opts.force_null, src->force_null, "FORCE_NULL", opts.force_null_all))
        return false;
    if (opts.default_string)
    {
        src->defaults.resize(cols.size());
        for (size_t i = 0; i < cols.size(); ++i)
        {
            const column_desc& c = r.columns[cols[i]];
            if (!default_of(c))
                continue;
            bound::expr_ptr d;
            program p;
            if (!bind_text(*default_of(c), r, c.type, d) || !compile(*d, none, p))
                return false;
            src->defaults[i] = std::move(p);
        }
    }
    if (where)
    {
        program p;
        if (!compile(*where, row, p))
            return false;
        src->where = std::move(p);
    }
    src->width = width_of(src->out);
    if (routed)
        return copy_routed(r, cols, std::move(m), std::move(src), out);
    m->columns = cols;
    m->children.push_back(std::move(src));
    out = std::move(m);
    return true;
}

bool planner::copy_routed(const relation_desc& r, const std::vector<uint16_t>& cols, std::unique_ptr<modify_node> m,
                          node_ptr src, node_ptr& out)
{
    // The table's row over the data's: a column it gives read, the others their default, or NULL.
    std::vector<int> given(r.columns.size(), -1);
    for (size_t i = 0; i < cols.size(); ++i)
        given[cols[i]] = static_cast<int>(i);
    layout sl;
    for (size_t i = 0; i < cols.size(); ++i)
        sl.cols[{0, static_cast<uint16_t>(cols[i] + 1)}] = static_cast<uint16_t>(i);
    const layout none;
    auto pr = make<project_node>();
    for (size_t i = 0; i < r.columns.size(); ++i)
    {
        program p;
        if (given[i] >= 0)
        {
            bound::column c;
            c.rte = 0;
            c.attno = static_cast<uint16_t>(i + 1);
            c.type = r.columns[i].type;
            if (!compile(c, sl, p))
                return false;
        }
        else if (m->defaults[i])
            p = std::move(*m->defaults[i]);
        else
        {
            bound::constant null;
            null.null = true;
            null.type = r.columns[i].type;
            if (!compile(null, none, p))
                return false;
        }
        pr->exprs.push_back(std::move(p));
        pr->out.push_back(r.columns[i].type);
        m->table.columns.push_back(r.columns[i].type);
    }
    pr->children.push_back(std::move(src));
    m->defaults.clear();
    m->table.relation = r.name;
    m->children.push_back(std::move(pr));
    // The leaves insert as an INSERT does: a bottom load is a table's, and each routed batch would open its own.
    if (!route_leaves(r, *m, nullptr))
        return false;
    out = std::move(m);
    return true;
}

// ── EXPLAIN ─────────────────────────────────────────────────────────────────

std::string planner::deparse(const bound::expr& e, const query& q) const
{
    const auto args = [&](const std::vector<bound::expr_ptr>& v, const char* sep) {
        std::string s;
        for (size_t i = 0; i < v.size(); ++i)
            s += (i ? sep : "") + deparse(*v[i], q);
        return s;
    };
    switch (e.k)
    {
    case bound::kind::column:
    {
        const auto& c = static_cast<const bound::column&>(e);
        if (c.levels_up || c.rte >= q.rtable.size())
            return "outer.c" + std::to_string(c.attno);
        const range_entry& r = q.rtable[c.rte];
        std::string name = "c" + std::to_string(c.attno);
        if (c.attno == 0)
            name = "ctid";
        else if (r.rel && c.attno <= r.rel->columns.size())
            name = r.rel->columns[c.attno - 1].name;
        else if (c.attno == r.tableoid_attno)
            name = "tableoid";
        else if (c.attno <= r.names.size())
            name = r.names[c.attno - 1];
        // A table's partitions read for it count as the table, so a query of one table names its columns bare.
        const bool several = std::count_if(q.rtable.begin(), q.rtable.end(), [](const range_entry& x) { return x.inh_parent < 0; }) > 1;
        return several || m_qualify ? shown_alias(q, c.rte) + "." + name : name;
    }
    case bound::kind::constant:
    {
        const auto& c = static_cast<const bound::constant&>(e);
        if (c.null)
            return "NULL";
        const type_oid t = c.type.oid;
        if (integer_family(t) || t == types::numeric || t == types::float8 || t == types::float4)
            return c.text;
        // A typed literal shows its value as the type writes it ('1111...'::uuid with its dashes).
        std::string shown = c.text;
        if (t != types::unknown && t != types::text)
        {
            arena a;
            datum d{};
            db_error de;
            if (from_text(c.type, c.text, a, d, de, m_o.time_zone))
            {
                shown.clear();
                to_text(c.type, d, shown, m_o.time_zone);
            }
        }
        std::string s = "'";
        for (const char ch : shown)
            s += ch == '\'' ? std::string("''") : std::string(1, ch);
        return s + "'::" + type_name(c.type) + (c.explicit_coll ? collate_clause(c.type.coll) : std::string());
    }
    case bound::kind::param: return "$" + std::to_string(static_cast<const bound::param&>(e).number);
    case bound::kind::call:
    {
        const auto& c = static_cast<const bound::call&>(e);
        const std::string& op = c.op.empty() ? c.user_op : c.op;
        if (!op.empty() && c.args.size() == 2)
            return "(" + deparse(*c.args[0], q) + " " + op + " " + deparse(*c.args[1], q) + ")";
        if (!op.empty() && c.args.size() == 1)
            return "(" + op + " " + deparse(*c.args[0], q) + ")";
        return std::string(c.func ? c.func->name : "f") + "(" + args(c.args, ", ") + ")";
    }
    case bound::kind::cast: return "(" + deparse(*static_cast<const bound::cast&>(e).arg, q) + ")::" + type_name(e.type);
    case bound::kind::and_: return "(" + args(static_cast<const bound::list&>(e).args, " AND ") + ")";
    case bound::kind::or_: return "(" + args(static_cast<const bound::list&>(e).args, " OR ") + ")";
    case bound::kind::not_: return "(NOT " + args(static_cast<const bound::list&>(e).args, "") + ")";
    case bound::kind::coalesce: return "COALESCE(" + args(static_cast<const bound::list&>(e).args, ", ") + ")";
    case bound::kind::null_test:
    {
        const auto& t = static_cast<const bound::test&>(e);
        return "(" + deparse(*t.arg, q) + (t.negated ? " IS NOT NULL)" : " IS NULL)");
    }
    case bound::kind::bool_test:
    {
        const auto& t = static_cast<const bound::test&>(e);
        using W = bound::test::what;
        const char* w = t.w == W::true_ ? "TRUE)" : t.w == W::false_ ? "FALSE)" : "UNKNOWN)";
        return "(" + deparse(*t.arg, q) + (t.negated ? " IS NOT " : " IS ") + w;
    }
    case bound::kind::distinct:
    {
        const auto& t = static_cast<const bound::test&>(e);
        return "(" + deparse(*t.arg, q) + (t.negated ? " IS NOT DISTINCT FROM " : " IS DISTINCT FROM ") +
               deparse(*t.other, q) + ")";
    }
    case bound::kind::in_list:
    {
        const auto& x = static_cast<const bound::quantified&>(e);
        return "(" + deparse(*x.left, q) + (x.all ? " <> ALL (" : " = ANY (") + args(x.items, ", ") + "))";
    }
    case bound::kind::any_all:
    {
        const auto& x = static_cast<const bound::quantified&>(e);
        return "(" + deparse(*x.left, q) + " " + x.op + (x.all ? " ALL (" : " ANY (") + deparse(*x.array, q) + "))";
    }
    case bound::kind::sublink: return "(SubPlan)";
    case bound::kind::field:
    {
        const auto& f = static_cast<const bound::field&>(e);
        return "(" + deparse(*f.base, q) + ")." + f.name;
    }
    case bound::kind::aggregate:
    {
        const auto& a = static_cast<const bound::aggregate&>(e);
        return std::string(a.func ? a.func->name : "agg") + "(" + (a.star ? std::string("*") : args(a.args, ", ")) + ")";
    }
    case bound::kind::window:
    {
        const auto& w = static_cast<const bound::window&>(e);
        return std::string(w.func ? w.func->name : "win") + "(" + (w.star ? std::string("*") : args(w.args, ", ")) +
               ") OVER (...)";
    }
    default: return "...";
    }
}

void planner::null_tests(std::vector<const bound::expr*>& v)
{
    for (const bound::expr*& p : v)
    {
        if (p->k != bound::kind::distinct)
            continue;
        const auto& t = static_cast<const bound::test&>(*p);
        for (const bool left : {true, false})
        {
            const bound::expr* side = left ? t.arg.get() : t.other.get();
            const bound::expr* rest = left ? t.other.get() : t.arg.get();
            if (!side || !rest || side->k != bound::kind::constant || !static_cast<const bound::constant&>(*side).null ||
                is_row_type(rest->type.oid) || rest->type.oid == types::record)
                continue;
            auto n = std::make_unique<bound::test>(bound::kind::null_test);
            n->type = p->type;
            n->loc = p->loc;
            n->negated = !t.negated;
            n->arg = clone_shifted(*rest, 0, true);
            if (n->arg)
            {
                p = n.get();
                m_owned.push_back(std::move(n));
            }
            break;
        }
    }
}

void planner::filter_detail(node& n, const char* what, const std::vector<const bound::expr*>& v, const query& q) const
{
    if (v.empty())
        return;
    std::string s = std::string(what) + ": ";
    if (v.size() == 1)
        s += deparse(*v[0], q);
    else
    {
        s += "(";
        for (size_t i = 0; i < v.size(); ++i)
            s += (i ? " AND " : "") + deparse(*v[i], q);
        s += ")";
    }
    n.details.push_back(std::move(s));
}

namespace
{

// Costs in Postgres' units, roughly: a row 0.01, a page 1; each node's total its children's and its own.
double cost_of(node& n)
{
    double c = 0;
    for (auto& ch : n.children)
        c += cost_of(*ch);
    switch (n.kind)
    {
    case node_kind::scan:
    case node_kind::index_scan:
        c += n.rows * 0.0125 + std::max(1.0, n.rows / 100) * (n.kind == node_kind::scan ? 1 : 4);
        break;
    case node_kind::sort:
    case node_kind::top_n: c += n.rows * std::log2(std::max(2.0, n.rows)) * 0.005; break;
    case node_kind::hash_join:
    case node_kind::hash_agg: c += n.rows * 0.02; break;
    default: c += n.rows * 0.01; break;
    }
    n.cost = c;
    return c;
}

std::string name_of(const node& n)
{
    switch (n.kind)
    {
    case node_kind::scan:
    {
        const auto& s = static_cast<const scan_node&>(n);
        return std::string(s.range.lower || s.range.upper ? "Index Scan" : "Seq Scan") + (s.reverse ? " Backward" : "");
    }
    case node_kind::index_scan:
    {
        const auto& s = static_cast<const index_scan_node&>(n);
        return std::string(s.key_only ? "Index Only Scan" : "Index Scan") + (s.reverse ? " Backward" : "");
    }
    case node_kind::gin_scan: return "Bitmap Heap Scan";
    case node_kind::vector_scan: return "Index Scan";
    case node_kind::gin_index:
        switch (static_cast<const gin_index_node&>(n).how)
        {
        case gin_index_node::combine::and_: return "BitmapAnd";
        case gin_index_node::combine::or_: return "BitmapOr";
        case gin_index_node::combine::none: break;
        }
        return "Bitmap Index Scan";
    case node_kind::function_scan: return "Function Scan";
    case node_kind::zip: return static_cast<const zip_node&>(n).project_set ? "ProjectSet" : "Function Scan";
    case node_kind::values: return static_cast<const values_node&>(n).rows.size() == 1 ? "Result" : "Values Scan";
    case node_kind::project:
    case node_kind::filter:
    case node_kind::result:
    case node_kind::routine: return "Result";
    case node_kind::nested_loop:
    {
        const auto t = static_cast<const nested_loop_node&>(n).type;
        return t == join_type::left ? "Nested Loop Left Join" : t == join_type::full ? "Nested Loop Full Join" : "Nested Loop";
    }
    case node_kind::hash_join:
    {
        const auto t = static_cast<const hash_join_node&>(n).type;
        return t == join_type::left   ? "Hash Left Join"
               : t == join_type::full ? "Hash Full Join"
               : t == join_type::semi ? "Hash Semi Join"
               : t == join_type::anti ? "Hash Anti Join"
                                      : "Hash Join";
    }
    case node_kind::merge_join: return "Merge Join";
    case node_kind::hash_agg:
    {
        const auto& a = static_cast<const aggregate_node&>(n);
        if (a.keys.empty())
            return "Aggregate";
        // A set without keys is one group whether rows come or not, which Postgres' MixedAggregate names.
        return std::any_of(a.grouping_sets.begin(), a.grouping_sets.end(), [](const auto& s) { return s.empty(); })
                   ? "MixedAggregate"
                   : "HashAggregate";
    }
    case node_kind::sort_agg: return "GroupAggregate";
    case node_kind::sort:
    case node_kind::top_n: return "Sort";
    case node_kind::limit: return "Limit";
    case node_kind::unique: return "Unique";
    case node_kind::append: return "Append";
    case node_kind::set_op: return "HashSetOp";
    case node_kind::lock_rows: return "LockRows";
    case node_kind::insert: return "Insert";
    case node_kind::update: return "Update";
    case node_kind::delete_: return "Delete";
    case node_kind::window: return "WindowAgg";
    case node_kind::materialize: return "Materialize";
    case node_kind::cte_scan: return "CTE Scan";
    case node_kind::recursive_union: return "Recursive Union";
    case node_kind::worktable_scan: return "WorkTable Scan";
    case node_kind::system_scan: return "Seq Scan";
    case node_kind::copy_source: return "Copy From";
    }
    return "?";
}

// A node's costs and what its run did, as the line after its name gives them.
std::string measures(const node& n, const explain_options& eo);

const char* sort_method_name(sort_node::method m)
{
    switch (m)
    {
    case sort_node::method::top_n: return "top-N heapsort";
    case sort_node::method::external_merge: return "external merge";
    default: return "quicksort";
    }
}

// A WITH query's subplan, kept as a Materialize over the query, which EXPLAIN shows as Postgres' "CTE name".
bool cte_subplan(const node& s)
{
    return s.kind == node_kind::materialize && !s.label.empty() && s.children.size() == 1;
}

// `shift` indents a subplan's nodes below its label; `ctes`, given for the root, are shown under it as initplans.
// A node kind an enable_* switch turns off.
enum class disabled_bit : uint8_t
{
    seqscan = 1, indexscan = 2, sort = 4, nestloop = 8, hashjoin = 16, mergejoin = 32, hashagg = 64
};

// Whether the planner took `n` although its switch was off, which Postgres 18's EXPLAIN shows as Disabled.
bool disabled(const node& n, uint8_t mask)
{
    disabled_bit b{};
    switch (n.kind)
    {
    case node_kind::scan:
    {
        const auto& s = static_cast<const scan_node&>(n);
        b = s.range.lower || s.range.upper ? disabled_bit::indexscan : disabled_bit::seqscan;
        break;
    }
    case node_kind::system_scan: b = disabled_bit::seqscan; break;
    case node_kind::index_scan:
    case node_kind::vector_scan: b = disabled_bit::indexscan; break;
    case node_kind::sort:
    case node_kind::top_n: b = disabled_bit::sort; break;
    case node_kind::nested_loop: b = disabled_bit::nestloop; break;
    case node_kind::hash_join: b = disabled_bit::hashjoin; break;
    case node_kind::merge_join: b = disabled_bit::mergejoin; break;
    case node_kind::hash_agg: b = disabled_bit::hashagg; break;
    default: return false;
    }
    return mask & static_cast<uint8_t>(b);
}

void explain_node(const node& n, int depth, const explain_options& eo, std::string& out, int shift = 0,
                  const plan* ctes = nullptr)
{
    // A projection over a child is shown as Postgres folds it: into the child.
    if (n.kind == node_kind::project && n.children.size() == 1 && n.details.empty())
    {
        explain_node(*n.children[0], depth, eo, out, shift, ctes);
        return;
    }
    std::string line;
    if (depth > 0)
        line = std::string(static_cast<size_t>(depth * 6 - 4 + shift), ' ') + "->  ";
    line += name_of(n) + n.label + measures(n, eo);
    out += line + "\n";
    char buf[160];
    const std::string pad(static_cast<size_t>((depth > 0 ? depth * 6 + 2 : 2) + shift), ' ');
    if (disabled(n, eo.disabled))
        out += pad + "Disabled: true\n";
    for (const std::string& d : n.details)
    {
        out += pad + d + "\n";
        if (eo.analyze && n.loops && n.removed && d.starts_with("Filter: "))
        {
            std::snprintf(buf, sizeof buf, "Rows Removed by Filter: %.0f", static_cast<double>(n.removed) / static_cast<double>(n.loops));
            out += pad + buf + "\n";
        }
        if (eo.analyze && n.loops && n.removed && d.starts_with("Conflict Filter: "))
        {
            std::snprintf(buf, sizeof buf, "Rows Removed by Conflict Filter: %llu", static_cast<unsigned long long>(n.removed));
            out += pad + buf + "\n";
        }
    }
    if (const auto* m = dynamic_cast<const modify_node*>(&n); eo.analyze && n.loops && m && m->on_conflict)
    {
        std::snprintf(buf, sizeof buf, "Tuples Inserted: %llu", static_cast<unsigned long long>(m->inserted));
        out += pad + buf + "\n";
        std::snprintf(buf, sizeof buf, "Conflicting Tuples: %llu", static_cast<unsigned long long>(m->conflicting));
        out += pad + buf + "\n";
    }
    // The visibility map's answer Postgres counts: none here, as every entry is read in the scan's own snapshot.
    if (eo.analyze && n.loops && n.kind == node_kind::index_scan && static_cast<const index_scan_node&>(n).key_only)
        out += pad + "Heap Fetches: 0\n";
    if (eo.analyze && n.loops)
        if (const auto* s = dynamic_cast<const sort_node*>(&n); s && s->used != sort_node::method::none)
        {
            std::snprintf(buf, sizeof buf, "Sort Method: %s  %s: %llukB", sort_method_name(s->used),
                          s->used == sort_node::method::external_merge ? "Disk" : "Memory",
                          static_cast<unsigned long long>(s->space_kb));
            out += pad + buf + "\n";
        }
    if (ctes)
        for (const node_ptr& sp : ctes->subplans)
            if (cte_subplan(*sp))
            {
                out += pad + "CTE" + sp->label + "\n";
                explain_node(*sp->children[0], depth + 1, eo, out, shift + 2);
            }
    for (size_t i = 0; i < n.children.size(); ++i)
    {
        // Postgres shows the hash a hash join builds as a Hash node over its inner side.
        if (n.kind == node_kind::hash_join && i == 1)
        {
            out += std::string(static_cast<size_t>((depth + 1) * 6 - 4 + shift), ' ') + "->  Hash" +
                   measures(*n.children[i], eo) + "\n";
            explain_node(*n.children[i], depth + 2, eo, out, shift);
        }
        else
            explain_node(*n.children[i], depth + 1, eo, out, shift);
    }
}

std::string measures(const node& n, const explain_options& eo)
{
    std::string line;
    char buf[160];
    if (eo.costs)
    {
        std::snprintf(buf, sizeof buf, "  (cost=0.00..%.2f rows=%.0f width=%u)", n.cost, std::max(1.0, std::round(n.rows)),
                      static_cast<unsigned>(n.width));
        line += buf;
    }
    if (eo.analyze)
    {
        const double loops = static_cast<double>(n.loops);
        if (!n.loops)
            std::snprintf(buf, sizeof buf, " (never executed)");
        else if (eo.timing)
            std::snprintf(buf, sizeof buf, " (actual time=%.3f..%.3f rows=%.2f loops=%llu)", n.actual_first_ms / loops,
                          n.actual_ms / loops, static_cast<double>(n.actual_rows) / loops, static_cast<unsigned long long>(n.loops));
        else
            std::snprintf(buf, sizeof buf, " (actual rows=%.2f loops=%llu)", static_cast<double>(n.actual_rows) / loops,
                          static_cast<unsigned long long>(n.loops));
        line += buf;
    }
    return line;
}

// The plan as Postgres' structured EXPLAIN formats give it: a tree of named fields, written as JSON, XML or YAML.
struct ex_obj;
struct ex_field
{
    enum class kind : uint8_t { text, number, list, plans };
    std::string key;
    kind k{kind::text};
    std::string value;
    std::vector<std::string> items;
    std::vector<ex_obj> plans;
};
struct ex_obj
{
    std::vector<ex_field> fields;
    void add(std::string key, std::string value, ex_field::kind k = ex_field::kind::text)
    {
        ex_field f;
        f.key = std::move(key);
        f.value = std::move(value);
        f.k = k;
        fields.push_back(std::move(f));
    }
};

std::string fixed(double v, int places)
{
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.*f", places, v);
    return buf;
}

// A key's list split at its top-level commas, as the text format joined it.
std::vector<std::string> split_list(std::string_view v)
{
    std::vector<std::string> out;
    int depth = 0;
    bool quoted = false;
    size_t from = 0;
    for (size_t i = 0; i < v.size(); ++i)
    {
        const char c = v[i];
        if (c == '\'')
            quoted = !quoted;
        else if (!quoted && c == '(')
            ++depth;
        else if (!quoted && c == ')')
            --depth;
        else if (!quoted && depth == 0 && c == ',' && i + 1 < v.size() && v[i + 1] == ' ')
        {
            out.emplace_back(v.substr(from, i - from));
            from = i + 2;
        }
    }
    out.emplace_back(v.substr(from));
    return out;
}

// The Hash node Postgres shows over a hash join's inner side, with that side's figures.
ex_obj hash_over(const node& inner, ex_obj child, const explain_options& eo)
{
    ex_obj o;
    o.add("Node Type", "Hash");
    o.add("Parent Relationship", "Inner");
    o.add("Parallel Aware", "false", ex_field::kind::number);
    o.add("Async Capable", "false", ex_field::kind::number);
    if (eo.costs)
    {
        o.add("Startup Cost", fixed(inner.cost, 2), ex_field::kind::number);
        o.add("Total Cost", fixed(inner.cost, 2), ex_field::kind::number);
        o.add("Plan Rows", fixed(std::max(1.0, std::round(inner.rows)), 0), ex_field::kind::number);
        o.add("Plan Width", std::to_string(inner.width), ex_field::kind::number);
    }
    if (eo.analyze)
    {
        const double loops = std::max<double>(1, static_cast<double>(inner.loops));
        if (eo.timing)
        {
            o.add("Actual Startup Time", fixed(inner.actual_ms / loops, 3), ex_field::kind::number);
            o.add("Actual Total Time", fixed(inner.actual_ms / loops, 3), ex_field::kind::number);
        }
        o.add("Actual Rows", fixed(static_cast<double>(inner.actual_rows) / loops, inner.loops ? 2 : 0),
              ex_field::kind::number);
        o.add("Actual Loops", std::to_string(inner.loops), ex_field::kind::number);
    }
    o.add("Disabled", "false", ex_field::kind::number);
    ex_field f;
    f.key = "Plans";
    f.k = ex_field::kind::plans;
    f.plans.push_back(std::move(child));
    o.fields.push_back(std::move(f));
    return o;
}

ex_obj structured(const node& top, const char* parent, const explain_options& eo)
{
    const node* np = &top;
    while (np->kind == node_kind::project && np->children.size() == 1 && np->details.empty())
        np = np->children[0].get();
    const node& n = *np;
    ex_obj o;
    std::string type = name_of(n), join, strategy, operation, direction;
    if (type.ends_with(" Backward"))
    {
        type.resize(type.size() - 9);
        direction = "Backward";
    }
    else if (type == "Index Scan" || type == "Index Only Scan")
        direction = "Forward";
    if (type.starts_with("Nested Loop"))
    {
        join = type == "Nested Loop" ? "Inner" : type.substr(12, type.size() - 17);
        type = "Nested Loop";
    }
    else if (type.ends_with(" Join"))
    {
        const size_t sp = type.find(' ');
        join = sp + 5 == type.size() ? "Inner" : type.substr(sp + 1, type.size() - sp - 6);
        type = type.substr(0, sp) + " Join";
    }
    else if (type == "Aggregate" || type == "HashAggregate" || type == "GroupAggregate" || type == "MixedAggregate")
    {
        strategy = type == "Aggregate"        ? "Plain"
                   : type == "HashAggregate"  ? "Hashed"
                   : type == "MixedAggregate" ? "Mixed"
                                              : "Sorted";
        type = "Aggregate";
    }
    else if (type == "HashSetOp")
    {
        strategy = "Hashed";
        type = "SetOp";
    }
    else if (n.kind == node_kind::insert || n.kind == node_kind::update || n.kind == node_kind::delete_)
    {
        operation = type;
        type = "ModifyTable";
    }
    o.add("Node Type", type);
    if (!strategy.empty())
        o.add("Strategy", strategy);
    if (type == "Aggregate")
        o.add("Partial Mode", "Simple");
    if (!operation.empty())
        o.add("Operation", operation);
    if (parent)
        o.add("Parent Relationship", parent);
    o.add("Parallel Aware", "false", ex_field::kind::number);
    o.add("Async Capable", "false", ex_field::kind::number);
    if (!join.empty())
        o.add("Join Type", join);
    if (!direction.empty())
        o.add("Scan Direction", direction);
    // The label's names: "using <index> on <relation> [<alias>]", "on <relation> [<alias>]".
    std::string_view l = n.label;
    while (l.starts_with(' '))
        l.remove_prefix(1);
    if (l.starts_with("using "))
    {
        l.remove_prefix(6);
        const size_t on = l.find(" on ");
        o.add("Index Name", std::string(l.substr(0, on)));
        l = on == std::string_view::npos ? std::string_view() : l.substr(on + 1);
    }
    if (l.starts_with("on "))
    {
        l.remove_prefix(3);
        const size_t sp = l.find(' ');
        const std::string name(l.substr(0, sp)), alias(sp == std::string_view::npos ? name : std::string(l.substr(sp + 1)));
        const bool function = n.kind == node_kind::function_scan || n.kind == node_kind::zip;
        // A VALUES has an alias alone, unquoted.
        if (n.kind == node_kind::values)
            o.add("Alias", name.size() > 1 && name.front() == '"' ? name.substr(1, name.size() - 2) : name);
        else
        {
            o.add(function ? "Function Name"
                  : n.kind == node_kind::cte_scan || n.kind == node_kind::worktable_scan ? "CTE Name"
                                                                                        : "Relation Name",
                  name);
            o.add("Alias", alias);
        }
    }
    else if (!l.empty() && (n.kind == node_kind::cte_scan || n.kind == node_kind::worktable_scan))
        o.add("CTE Name", std::string(l));
    if (eo.costs)
    {
        o.add("Startup Cost", "0.00", ex_field::kind::number);
        o.add("Total Cost", fixed(n.cost, 2), ex_field::kind::number);
        o.add("Plan Rows", fixed(std::max(1.0, std::round(n.rows)), 0), ex_field::kind::number);
        o.add("Plan Width", std::to_string(n.width), ex_field::kind::number);
    }
    if (eo.analyze)
    {
        // A node never run shows zeros, its rows without decimals, as ExplainNode does.
        const double loops = std::max<double>(1, static_cast<double>(n.loops));
        if (eo.timing)
        {
            o.add("Actual Startup Time", fixed(n.actual_first_ms / loops, 3), ex_field::kind::number);
            o.add("Actual Total Time", fixed(n.actual_ms / loops, 3), ex_field::kind::number);
        }
        o.add("Actual Rows", fixed(static_cast<double>(n.actual_rows) / loops, n.loops ? 2 : 0), ex_field::kind::number);
        o.add("Actual Loops", std::to_string(n.loops), ex_field::kind::number);
    }
    o.add("Disabled", disabled(n, eo.disabled) ? "true" : "false", ex_field::kind::number);
    for (const std::string& d : n.details)
    {
        const size_t c = d.find(": ");
        if (c == std::string::npos)
            continue;
        std::string key = d.substr(0, c), value = d.substr(c + 2);
        if (key.ends_with(" Key") || key == "Conflict Arbiter Indexes")
        {
            ex_field f;
            f.key = std::move(key);
            f.k = ex_field::kind::list;
            f.items = split_list(value);
            o.fields.push_back(std::move(f));
        }
        else
        {
            const bool number = !value.empty() && std::all_of(value.begin(), value.end(), [](char ch) { return ch >= '0' && ch <= '9'; });
            const bool filter = key == "Filter", conflict_filter = key == "Conflict Filter";
            o.add(std::move(key), std::move(value), number ? ex_field::kind::number : ex_field::kind::text);
            if (filter && eo.analyze)
                o.add("Rows Removed by Filter",
                      fixed(n.loops ? static_cast<double>(n.removed) / static_cast<double>(n.loops) : 0, 0), ex_field::kind::number);
            if (conflict_filter && eo.analyze)
                o.add("Rows Removed by Conflict Filter", fixed(static_cast<double>(n.removed), 0), ex_field::kind::number);
        }
    }
    if (const auto* m = dynamic_cast<const modify_node*>(&n); eo.analyze && m && m->on_conflict)
    {
        o.add("Tuples Inserted", std::to_string(m->inserted), ex_field::kind::number);
        o.add("Conflicting Tuples", std::to_string(m->conflicting), ex_field::kind::number);
    }
    if (eo.analyze && n.loops && n.kind == node_kind::index_scan && static_cast<const index_scan_node&>(n).key_only)
        o.add("Heap Fetches", "0", ex_field::kind::number);
    if (eo.analyze && n.loops)
        if (const auto* s = dynamic_cast<const sort_node*>(&n); s && s->used != sort_node::method::none)
        {
            o.add("Sort Method", sort_method_name(s->used));
            o.add("Sort Space Used", std::to_string(s->space_kb), ex_field::kind::number);
            o.add("Sort Space Type", s->used == sort_node::method::external_merge ? "Disk" : "Memory");
        }
    if (!n.children.empty())
    {
        ex_field f;
        f.key = "Plans";
        f.k = ex_field::kind::plans;
        const bool join_node = n.kind == node_kind::nested_loop || n.kind == node_kind::hash_join || n.kind == node_kind::merge_join;
        const bool members = n.kind == node_kind::append || n.kind == node_kind::set_op || n.kind == node_kind::recursive_union;
        for (size_t i = 0; i < n.children.size(); ++i)
        {
            if (n.kind == node_kind::hash_join && i == 1)
                f.plans.push_back(hash_over(*n.children[i], structured(*n.children[i], "Outer", eo), eo));
            else
                f.plans.push_back(structured(*n.children[i], members ? "Member" : join_node && i == 1 ? "Inner" : "Outer", eo));
        }
        o.fields.push_back(std::move(f));
    }
    return o;
}

std::string json_quote(std::string_view s)
{
    std::string out = "\"";
    for (const char c : s)
    {
        if (c == '"' || c == '\\')
            out += '\\', out += c;
        else if (c == '\n')
            out += "\\n";
        else if (c == '\t')
            out += "\\t";
        else if (static_cast<unsigned char>(c) < 0x20)
        {
            char buf[8];
            std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(static_cast<unsigned char>(c)));
            out += buf;
        }
        else
            out += c;
    }
    return out + "\"";
}

std::string xml_escape(std::string_view s)
{
    std::string out;
    for (const char c : s)
        out += c == '&' ? std::string("&amp;") : c == '<' ? std::string("&lt;") : c == '>' ? std::string("&gt;") : std::string(1, c);
    return out;
}

void write_json(const ex_obj& o, size_t ind, std::string& out)
{
    const std::string pad(ind + 2, ' ');
    out += "{\n";
    for (size_t i = 0; i < o.fields.size(); ++i)
    {
        const ex_field& f = o.fields[i];
        out += pad + json_quote(f.key) + ": ";
        if (f.k == ex_field::kind::text)
            out += json_quote(f.value);
        else if (f.k == ex_field::kind::number)
            out += f.value;
        else if (f.k == ex_field::kind::list)
        {
            out += "[";
            for (size_t j = 0; j < f.items.size(); ++j)
                out += (j ? ", " : "") + json_quote(f.items[j]);
            out += "]";
        }
        else
        {
            out += "[\n";
            for (size_t j = 0; j < f.plans.size(); ++j)
            {
                out += pad + "  ";
                write_json(f.plans[j], ind + 4, out);
                out += j + 1 < f.plans.size() ? ",\n" : "\n";
            }
            out += pad + "]";
        }
        out += i + 1 < o.fields.size() ? ",\n" : "\n";
    }
    out += std::string(ind, ' ') + "}";
}

void write_xml(const ex_obj& o, size_t ind, std::string& out)
{
    const std::string pad(ind, ' ');
    for (const ex_field& f : o.fields)
    {
        std::string tag = f.key;
        std::replace(tag.begin(), tag.end(), ' ', '-');
        if (f.k == ex_field::kind::text || f.k == ex_field::kind::number)
            out += pad + "<" + tag + ">" + xml_escape(f.value) + "</" + tag + ">\n";
        else if (f.k == ex_field::kind::list)
        {
            out += pad + "<" + tag + ">\n";
            for (const std::string& x : f.items)
                out += pad + "  <Item>" + xml_escape(x) + "</Item>\n";
            out += pad + "</" + tag + ">\n";
        }
        else
        {
            out += pad + "<Plans>\n";
            for (const ex_obj& p : f.plans)
            {
                out += pad + "  <Plan>\n";
                write_xml(p, ind + 4, out);
                out += pad + "  </Plan>\n";
            }
            out += pad + "</Plans>\n";
        }
    }
}

// Fields of an object at `ind`; a list item puts "- " before its first field.
void write_yaml(const ex_obj& o, size_t ind, bool item, std::string& out)
{
    const size_t base = ind + (item ? 2 : 0);
    for (size_t i = 0; i < o.fields.size(); ++i)
    {
        const ex_field& f = o.fields[i];
        out += item && i == 0 ? std::string(ind, ' ') + "- " : std::string(base, ' ');
        out += f.key + ": ";
        if (f.k == ex_field::kind::text)
            out += json_quote(f.value) + "\n";
        else if (f.k == ex_field::kind::number)
            out += f.value + "\n";
        else if (f.k == ex_field::kind::list)
        {
            out += "\n";
            for (const std::string& x : f.items)
                out += std::string(base + 2, ' ') + "- " + json_quote(x) + "\n";
        }
        else
        {
            out += "\n";
            for (const ex_obj& p : f.plans)
                write_yaml(p, base + 2, true, out);
        }
    }
}

}   // namespace

}   // namespace detail

bool make_copy_plan(const relation_desc& r, const std::vector<uint16_t>& columns, const copy_options& opts,
                    const bound::expr* where, const plan_options& o, plan& out, plan_error& err)
{
    out = plan{};
    detail::planner p(o, err, out);
    if (!p.copy_from(r, columns, opts, where, out.root))
        return false;
    out.tag = "COPY";
    out.writes = !r.temporary;
    detail::cost_of(*out.root);
    return true;
}

bool target_of(const relation_desc& r, const plan_options& o, target_table& out, plan_error& err)
{
    plan scratch;
    detail::planner p(o, err, scratch);
    return p.target(r, out);
}

bool make_plan(const query& q, const plan_options& o, plan& out, plan_error& err)
{
    out = plan{};
    out.mysql = o.bind && o.bind->mysql;
    using B = detail::disabled_bit;
    for (const auto& [on, bit] : {std::pair{o.enable_seqscan, B::seqscan}, {o.enable_indexscan, B::indexscan},
                                  {o.enable_sort, B::sort}, {o.enable_nestloop, B::nestloop},
                                  {o.enable_hashjoin, B::hashjoin}, {o.enable_mergejoin, B::mergejoin},
                                  {o.enable_hashagg, B::hashagg}})
        if (!on)
            out.disabled |= static_cast<uint8_t>(bit);
    detail::planner p(o, err, out);
    const detail::planner::noting noted(p);
    const detail::layout none;
    if (!p.plan_changes(q))
        return false;
    if (q.cmd == query::command::select || q.cmd == query::command::values)
    {
        double rows = 0;
        if (!p.plan_query(q, none, out.root, rows))
            return false;
        for (const target_entry& t : q.targets)
            if (!t.junk)
            {
                out.names.push_back(t.name);
                out.types.push_back(t.e->type);
            }
        out.tag = "SELECT";
    }
    else
    {
        if (!p.plan_dml(q, out.root))
            return false;
        for (const target_entry& t : q.returning)
        {
            out.names.push_back(t.name);
            out.types.push_back(t.e->type);
        }
        out.tag = q.cmd == query::command::insert ? "INSERT" : q.cmd == query::command::update ? "UPDATE" : "DELETE";
    }
    out.params = q.param_types;
    detail::cost_of(*out.root);
    for (auto& s : out.subplans)
        detail::cost_of(*s);
    p.mark_unread(out);
    return true;
}

std::string explain(const plan& p, const explain_options& given)
{
    explain_options eo = given;
    eo.disabled = p.disabled;
    const explain_format f = eo.format;
    if (f != explain_format::text)
    {
        if (!p.root)
            return {};
        detail::ex_obj root = detail::structured(*p.root, nullptr, eo);
        // Each subplan under the root, as Postgres hangs it under the node that runs it.
        size_t initplans = 0;
        for (size_t i = 0; i < p.subplans.size(); ++i)
        {
            // A WITH query is an InitPlan named "CTE name", before the root's children; any other a SubPlan after.
            const bool cte = detail::cte_subplan(*p.subplans[i]);
            detail::ex_obj s = detail::structured(cte ? *p.subplans[i]->children[0] : *p.subplans[i],
                                                  cte ? "InitPlan" : "SubPlan", eo);
            const auto rel = std::find_if(s.fields.begin(), s.fields.end(), [](const detail::ex_field& x) { return x.key == "Parent Relationship"; });
            s.fields.insert(rel + 1, detail::ex_field{"Subplan Name", detail::ex_field::kind::text,
                                                      cte ? "CTE" + p.subplans[i]->label : "SubPlan " + std::to_string(i + 1),
                                                      {}, {}});
            auto it = std::find_if(root.fields.begin(), root.fields.end(), [](const detail::ex_field& x) { return x.key == "Plans"; });
            if (it == root.fields.end())
            {
                root.fields.push_back(detail::ex_field{"Plans", detail::ex_field::kind::plans, {}, {}, {}});
                it = std::prev(root.fields.end());
            }
            if (cte)
                it->plans.insert(it->plans.begin() + static_cast<std::ptrdiff_t>(initplans++), std::move(s));
            else
                it->plans.push_back(std::move(s));
        }
        std::string out;
        if (f == explain_format::json)
        {
            out = "[\n  {\n    \"Plan\": ";
            detail::write_json(root, 4, out);
            if (eo.analyze && eo.summary)
                out += ",\n    \"Planning Time\": " + detail::fixed(eo.planning_ms, 3);
            if (eo.analyze)
                out += ",\n    \"Triggers\": [\n    ]";
            if (eo.analyze && eo.summary)
                out += ",\n    \"Execution Time\": " + detail::fixed(eo.execution_ms, 3);
            out += "\n  }\n]";
        }
        else if (f == explain_format::xml)
        {
            out = "<explain xmlns=\"http://www.postgresql.org/2009/explain\">\n  <Query>\n    <Plan>\n";
            detail::write_xml(root, 6, out);
            out += "    </Plan>\n";
            if (eo.analyze && eo.summary)
                out += "    <Planning-Time>" + detail::fixed(eo.planning_ms, 3) + "</Planning-Time>\n";
            if (eo.analyze)
                out += "    <Triggers>\n    </Triggers>\n";
            if (eo.analyze && eo.summary)
                out += "    <Execution-Time>" + detail::fixed(eo.execution_ms, 3) + "</Execution-Time>\n";
            out += "  </Query>\n</explain>";
        }
        else
        {
            out = "- Plan: \n";
            detail::write_yaml(root, 4, false, out);
            if (eo.analyze && eo.summary)
                out += "  Planning Time: " + detail::fixed(eo.planning_ms, 3) + "\n";
            if (eo.analyze)
                out += "  Triggers: \n";
            if (eo.analyze && eo.summary)
                out += "  Execution Time: " + detail::fixed(eo.execution_ms, 3) + "\n";
            out.pop_back();
        }
        return out;
    }
    std::string out;
    if (p.root)
        detail::explain_node(*p.root, 0, eo, out, 0, &p);
    for (size_t i = 0; i < p.subplans.size(); ++i)
    {
        if (detail::cte_subplan(*p.subplans[i]))
            continue;
        out += "  SubPlan " + std::to_string(i + 1) + "\n";
        detail::explain_node(*p.subplans[i], 1, eo, out);
    }
    if (eo.analyze && eo.summary)
    {
        char buf[96];
        std::snprintf(buf, sizeof buf, "Planning Time: %.3f ms\nExecution Time: %.3f ms\n", eo.planning_ms, eo.execution_ms);
        out += buf;
    }
    if (!out.empty())
        out.pop_back();
    return out;
}

std::string explain(const plan& p, bool costs, bool analyze, explain_format f)
{
    explain_options eo;
    eo.costs = costs;
    eo.analyze = analyze;
    eo.format = f;
    return explain(p, eo);
}

}   // namespace socketley::sql::db
