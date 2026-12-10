// The binder's statements: FROM and its joins, the target list and *, WHERE, GROUP BY and HAVING with their checks,
// windows, ORDER BY, DISTINCT, LIMIT, VALUES, set operations, WITH, and the three changes with RETURNING and ON
// CONFLICT; the rights each relation needs, checked last.
#include <algorithm>
#include <cstdlib>
#include <functional>
#include <numeric>
#include <set>
#include <utility>

#include "db_bind_internal.h"
#include "db_geo.h"
#include "db_partition.h"
#include "db_plan_internal.h"
#include "db_pgcatalog.h"
#include "db_txn.h"

namespace socketley::sql::db
{

namespace detail
{

namespace
{

constexpr uint32_t acl_insert = acl::insert, acl_select = acl::select, acl_update = acl::update,
                   acl_delete = acl::delete_;

template <class T, class... A>
std::unique_ptr<T> make(A&&... a)
{
    return std::make_unique<T>(std::forward<A>(a)...);
}

// A relation's live (not dropped) columns as a range entry's names and types; the attno map is identity over all
// columns, dropped ones named "" so no name reaches them.
void relation_columns(const relation_desc& r, range_entry& e)
{
    for (const column_desc& c : r.columns)
    {
        e.names.push_back(c.dropped ? std::string() : c.name);
        e.types.push_back(c.type);
    }
}

// Walks a bound expression tree, children before the node.
template <class F>
void walk(bound::expr& e, F&& f)
{
    switch (e.k)
    {
    case bound::kind::call:
        for (auto& a : static_cast<bound::call&>(e).args)
            walk(*a, f);
        break;
    case bound::kind::cast:
        walk(*static_cast<bound::cast&>(e).arg, f);
        break;
    case bound::kind::and_:
    case bound::kind::or_:
    case bound::kind::not_:
    case bound::kind::coalesce:
    case bound::kind::nullif:
    case bound::kind::greatest:
    case bound::kind::least:
    case bound::kind::array:
    case bound::kind::row:
    case bound::kind::grouping:
        for (auto& a : static_cast<bound::list&>(e).args)
            walk(*a, f);
        break;
    case bound::kind::case_:
    {
        auto& c = static_cast<bound::case_&>(e);
        for (auto& [w, r] : c.whens)
        {
            walk(*w, f);
            walk(*r, f);
        }
        if (c.otherwise)
            walk(*c.otherwise, f);
        break;
    }
    case bound::kind::null_test:
    case bound::kind::bool_test:
    case bound::kind::distinct:
    {
        auto& t = static_cast<bound::test&>(e);
        walk(*t.arg, f);
        if (t.other)
            walk(*t.other, f);
        break;
    }
    case bound::kind::in_list:
    case bound::kind::any_all:
    {
        auto& q = static_cast<bound::quantified&>(e);
        walk(*q.left, f);
        for (auto& x : q.items)
            walk(*x, f);
        if (q.array)
            walk(*q.array, f);
        break;
    }
    case bound::kind::sublink:
        if (auto& s = static_cast<bound::sublink&>(e); s.test)
            walk(*s.test, f);
        break;
    case bound::kind::subscript:
    {
        auto& s = static_cast<bound::subscript&>(e);
        walk(*s.base, f);
        for (auto& [lo, hi] : s.ranges)
        {
            if (lo)
                walk(*lo, f);
            if (hi)
                walk(*hi, f);
        }
        break;
    }
    // An aggregate's and a window's own arguments are below the grouping, so the walk does not enter them.
    default:
        break;
    }
    f(e);
}

}   // namespace

// ── FROM ────────────────────────────────────────────────────────────────────

namespace
{

struct from_binder
{
    binder& b;
    scope& sc;
    query& q;

    uint16_t add(range_entry e)
    {
        q.rtable.push_back(std::move(e));
        return static_cast<uint16_t>(q.rtable.size() - 1);
    }

    const cte_entry* find_cte(std::string_view name, const query*& owner) const
    {
        for (const scope* s = &sc; s; s = s->cte_up ? s->cte_up : s->outer)
            if (s->ctes)
                for (const cte_entry& c : *s->ctes)
                    if (c.name == name)
                    {
                        owner = s->q;
                        return &c;
                    }
        return nullptr;
    }

    // One FROM item into the range table; its names into `names` (a join's children's aliases too).
    bool item(const ast::from_item& f, std::vector<visible>& names, uint16_t& out)
    {
        switch (f.kind)
        {
        case ast::from_kind::table:
        {
            const auto& t = static_cast<const ast::table_ref&>(f);
            range_entry e;
            const std::string name = t.name.last();
            const query* owner = nullptr;
            const cte_entry* cte = t.name.parts.size() == 1 ? find_cte(name, owner) : nullptr;
            if (cte)
            {
                e.t = range_entry::type::cte;
                e.alias = t.alias.present() ? t.alias.name : name;
                // A change in WITH is read through its RETURNING.
                const bool change = cte->q->cmd != query::command::select && cte->q->cmd != query::command::values;
                if (change && cte->q->returning.empty())
                    return b.fail("42P10", "WITH query \"" + name + "\" does not have a RETURNING clause", t.loc);
                for (const target_entry& te : change ? cte->q->returning : cte->q->targets)
                    if (!te.junk)
                    {
                        e.names.push_back(te.name);
                        e.types.push_back(te.e->type);
                    }
                const_cast<cte_entry*>(cte)->references++;
                e.cte_name = cte->name;
                const auto& rt = b.m_recursive_terms;
                // A worktable's owner and index lead record_fields to its non-recursive term.
                e.worktable = std::find(rt.begin(), rt.end(), cte) != rt.end();
                if (e.worktable)
                {
                    for (const auto& [an, at] : cte->added)
                    {
                        e.names.push_back(an);
                        e.types.push_back(at);
                    }
                    e.hidden = static_cast<uint16_t>(cte->hidden + cte->added.size());
                }
                e.cte_owner = owner;
                e.cte_index = static_cast<int>(cte - owner->ctes.data());
            }
            else
            {
                const relation_desc* r = nullptr;
                // pg_catalog first, as Postgres searches it before the path unless the path names it.
                std::shared_ptr<const relation_desc> sys;
                if (t.name.parts.size() == 1)
                    sys = system_relation(pg_catalog_namespace, name);
                else if (t.name.parts.size() == 2 && t.name.parts[0] == "pg_catalog")
                    sys = system_relation(pg_catalog_namespace, name);
                else if (t.name.parts.size() == 2 && t.name.parts[0] == "information_schema" &&
                         (b.cx().mysql || !name.starts_with("innodb_")))
                    sys = system_relation(information_schema_namespace, name);
                if (sys)
                    r = sys.get();
                else if (t.name.parts.size() == 1)
                    r = b.cx().catalog->resolve(name, b.cx().search_path);
                else if (t.name.parts.size() == 2)
                {
                    if (other_temp_schema(b.cx(), t.name.parts[0]))
                        return b.fail("0A000", "cannot access temporary tables of other sessions", f.loc);
                    const schema_desc* s = find_schema(b.cx(), t.name.parts[0]);
                    if (!s)
                        return b.fail("3F000", "schema \"" + t.name.parts[0] + "\" does not exist", f.loc);
                    // A schema named in the text needs USAGE where it is named, as Postgres' namespace lookup checks
                    // it; a view's own names are its owner's, checked with its query.
                    if (b.view_depth == 0 && !b.cx().superuser)
                    {
                        principal scratch;
                        const principal& p = who_of(b.cx(), scratch);
                        if (!(rights_of(*b.cx().catalog, s->id, acl::object::schema, s->owner, p) & acl::usage))
                            return b.fail("42501", "permission denied for schema " + s->name,
                                          t.name.loc ? t.name.loc : f.loc);
                    }
                    r = b.cx().catalog->relation(s->id, name);
                }
                else
                    return b.fail("0A000", "cross-database references are not implemented: " + t.name.parts[0], f.loc);
                if (!r && t.name.parts.size() == 1 && b.future_cte(name))
                    return b.fail_detail("42P01", "relation \"" + name + "\" does not exist",
                                         t.name.loc ? t.name.loc : f.loc,
                                         "There is a WITH item named \"" + name +
                                             "\", but it cannot be referenced from this part of the query.",
                                         "Use WITH RECURSIVE, or re-order the WITH items to remove forward references.");
                if (!r)
                    return b.fail("42P01", "relation \"" + name + "\" does not exist", t.name.loc ? t.name.loc : f.loc);
                if (r->k == relation_desc::kind::composite)
                    return b.fail_detail("42809", "cannot open relation \"" + name + "\"", t.name.loc ? t.name.loc : f.loc,
                                         "This operation is not supported for composite types.");
                if (b.cx().on_relation && b.view_depth == 0)
                    b.cx().on_relation(t, *r);
                if (r->k == relation_desc::kind::view || r->k == relation_desc::kind::sequence)
                {
                    // A view is its query as a subquery under its name, as Postgres' rewriter expands it; a sequence
                    // is its one row of state.
                    std::vector<ast::statement_ptr> stmts;
                    ast::parse_error pe;
                    const std::string sql = r->k == relation_desc::kind::view
                                                ? r->view_sql
                                                : "SELECT last_value, 0::bigint AS log_cnt, is_called FROM "
                                                  "pg_catalog.pg_get_sequence_data(" + std::to_string(r->id) + "::oid::regclass)";
                    if (!ast::parse(sql, stmts, pe) || stmts.size() != 1 || stmts[0]->kind != ast::stmt_kind::select)
                        return b.fail("XX000", "the query of view \"" + name + "\" does not read: " + pe.message, f.loc);
                    e.t = range_entry::type::subquery;
                    e.alias = t.alias.present() ? t.alias.name : name;
                    for (const auto& sp : b.cx().catalog->relations())
                        if (sp.get() == r)
                            e.view = sp;
                    e.required_rights = acl_select;
                    ++b.view_depth;
                    b.m_view_owners.push_back(r->owner);
                    const bool bound = b.select(*static_cast<const ast::select_statement&>(*stmts[0]).select, nullptr, e.sub);
                    b.m_view_owners.pop_back();
                    --b.view_depth;
                    if (!bound)
                        return false;
                    // A view's columns go by its own names: CREATE VIEW v (a, b) names them past its query's.
                    for (const target_entry& te : e.sub->targets)
                        if (!te.junk)
                        {
                            const size_t k = e.names.size();
                            e.names.push_back(r->k == relation_desc::kind::view && k < r->columns.size()
                                                  ? r->columns[k].name
                                                  : te.name);
                            e.types.push_back(te.e->type);
                        }
                }
                else
                {
                    e.t = range_entry::type::relation;
                    e.rel = sys;
                    for (const auto& sp : b.cx().catalog->relations())
                        if (!sys && sp.get() == r)
                            e.rel = sp;
                    e.alias = t.alias.present() ? t.alias.name : name;
                    relation_columns(*r, e);
                    e.required_rights = acl_select;
                }
            }
            if (t.alias.present() && !t.alias.columns.empty())
            {
                if (t.alias.columns.size() > e.names.size())
                    return b.fail("42P10", "table \"" + e.alias + "\" has " + std::to_string(e.names.size()) +
                                               " columns available but " + std::to_string(t.alias.columns.size()) +
                                               " columns specified", 0);
                for (size_t i = 0, j = 0; i < t.alias.columns.size(); ++j)
                    if (!e.names[j].empty())
                        e.names[j] = t.alias.columns[i++];
            }
            const bool parted = e.t == range_entry::type::relation && e.rel &&
                                e.rel->k == relation_desc::kind::partitioned;
            out = add(std::move(e));
            names.push_back({out, true, true});
            // A partitioned table is read as its leaf partitions (none for ONLY), each a range entry of its own.
            if (parted)
            {
                auto router = partition_router::build(*b.cx().catalog, *q.rtable[out].rel, b.cx().time_zone);
                if (!t.only)
                    for (const partition_router::leaf& l : router->leaves())
                    {
                        range_entry c;
                        c.t = range_entry::type::relation;
                        c.rel = l.rel;
                        c.alias = l.rel->name;
                        c.in_from = false;
                        c.inh_parent = out;
                        relation_columns(*l.rel, c);
                        const uint16_t at = add(std::move(c));
                        q.rtable[out].inh_children.push_back(at);
                        q.rtable[out].inh_maps.push_back(l.from_parent);
                    }
                q.rtable[out].router = std::move(router);
            }
            return b.from_security(q, out, false);
        }
        case ast::from_kind::subselect:
        {
            const auto& s = static_cast<const ast::subselect_ref&>(f);
            // Without an alias (allowed since Postgres 16) its columns are reached unqualified only.
            range_entry e;
            e.t = range_entry::type::subquery;
            e.alias = s.alias.present() ? s.alias.name : std::string();
            e.lateral = f.lateral;
            // A LATERAL subquery sees the items before it; the others only the outer levels.
            scope inner;
            inner.q = &q;
            inner.outer = sc.outer;
            if (f.lateral)
            {
                inner.names = sc.names;
                inner.ctes = sc.ctes;
                const bool was = std::exchange(sc.in_from, true);
                const bool bound = b.select(*s.sub, &sc, e.sub);
                sc.in_from = was;
                if (!bound)
                    return false;
            }
            else if (!b.select(*s.sub, sc.outer, e.sub, &sc))
                return false;
            for (const target_entry& te : e.sub->targets)
                if (!te.junk)
                {
                    e.names.push_back(te.name);
                    e.types.push_back(te.e->type);
                }
            if (s.alias.columns.size() > e.names.size())
                return b.fail("42P10", "table \"" + (s.alias.present() ? s.alias.name : std::string("unnamed_subquery")) +
                                           "\" has " + std::to_string(e.names.size()) + " columns available but " +
                                           std::to_string(s.alias.columns.size()) + " columns specified", 0);
            for (size_t i = 0; i < s.alias.columns.size() && i < e.names.size(); ++i)
                e.names[i] = s.alias.columns[i];
            out = add(std::move(e));
            names.push_back({out, true, true});
            return true;
        }
        case ast::from_kind::function:
        {
            const auto& fn = static_cast<const ast::function_ref&>(f);
            range_entry e;
            e.t = range_entry::type::function;
            e.ordinality = fn.ordinality;
            e.lateral = true;   // a function in FROM may refer to the items before it, as Postgres allows
            bool named_out = false;
            for (const auto& call : fn.funcs)
            {
                bound::expr_ptr x;
                b.m_from_routines.clear();
                if (!b.expr(*call, sc, place::function_args, x))
                    return false;
                // A function in LANGUAGE sql or plpgsql: its value is the row, its set's array the rows.
                std::optional<binder::from_routine> rt;
                for (const binder::from_routine& r : b.m_from_routines)
                    if (r.e == x.get())
                        rt = r;
                    else if (r.set)
                        return b.fail("0A000", "set-returning functions must appear at top level of FROM", f.loc);
                b.m_from_routines.clear();
                if (rt)
                {
                    if (fn.funcs.size() != 1)
                        return b.fail("0A000", "ROWS FROM of a function in language " + rt->f->language +
                                                   " is not supported", f.loc);
                    const type_info* ti = rt->set ? type_of(x->type.oid) : nullptr;
                    const type_ref elem = rt->set ? type_ref{ti ? ti->element : types::text, -1} : x->type;
                    std::vector<std::pair<std::string, type_ref>> cols;
                    for (const function_desc::arg& a : rt->f->args)
                        if (a.mode == 'o' || a.mode == 'b' || a.mode == 't')
                            cols.emplace_back(a.name.empty() ? "column" + std::to_string(cols.size() + 1) : a.name, a.type);
                    if (cols.size() > 1)
                    {
                        for (auto& [cn, ct] : cols)
                        {
                            e.names.push_back(cn);
                            e.types.push_back(ct);
                        }
                        e.expand_row = true;
                        named_out = true;
                    }
                    else
                    {
                        e.names.push_back(cols.size() == 1 && !rt->f->args.empty() ? cols[0].first : binder::column_name(*call));
                        e.types.push_back(elem);
                        named_out = cols.size() == 1;
                    }
                    e.routine_value = true;
                    e.routine_set = rt->set;
                    e.function_name = rt->f->name;
                    e.functions.push_back(std::move(x));
                    continue;
                }
                // A function of several output columns (json_each's key and value) gives each as a column.
                const func_info* fi = x->k == bound::kind::call ? static_cast<const bound::call&>(*x).func : nullptr;
                if (fi && !fi->out_columns.empty())
                    for (size_t k = 0; k < fi->out_columns.size(); ++k)
                    {
                        e.names.emplace_back(fi->out_columns[k].first);
                        e.types.push_back(bound::srf_column_type(static_cast<const bound::call&>(*x), k));
                    }
                else
                {
                    e.names.push_back(fi && !fi->out_name.empty() ? std::string(fi->out_name) : binder::column_name(*call));
                    e.types.push_back(x->type);
                    named_out = fi && !fi->out_name.empty();
                }
                e.functions.push_back(std::move(x));
            }
            // A function of a composite type gives the type's fields as its columns, as Postgres expands it.
            if (fn.funcs.size() == 1 && e.types.size() == 1 && e.types[0].oid != types::record &&
                is_row_type(e.types[0].oid) && fn.column_types.empty())
            {
                std::vector<std::pair<std::string, type_ref>> fields;
                if (b.composite_fields(e.types[0].oid, fields))
                {
                    e.names.clear();
                    e.types.clear();
                    for (const auto& [fname, ftype] : fields)
                    {
                        e.names.push_back(fname);
                        e.types.push_back(ftype);
                    }
                    e.expand_row = true;
                    named_out = true;
                }
            }
            // A function of type record takes its columns from the definition list AS t(a int, b text).
            const bool record = e.types.size() == 1 && e.types[0].oid == types::record && !e.expand_row;
            if (!fn.column_types.empty())
            {
                if (fn.funcs.size() != 1 || !record)
                    return b.fail("42601", "a column definition list is only allowed for functions returning \"record\"",
                                  f.loc);
                e.names.clear();
                e.types.clear();
                for (const auto& [cn, tn] : fn.column_types)
                {
                    type_ref t;
                    if (!b.type_of_name(tn, t))
                        return false;
                    e.names.push_back(cn);
                    e.types.push_back(t);
                }
                e.record_columns = true;
                // json_to_record makes its columns from the keys; any other gives one record to take apart.
                const auto* call0 = e.functions[0]->k == bound::kind::call
                                        ? static_cast<const bound::call*>(e.functions[0].get()) : nullptr;
                const std::string_view fname = call0 && call0->func ? call0->func->name : std::string_view();
                e.expand_row = !fname.ends_with("_to_record") && !fname.ends_with("_to_recordset");
            }
            else if (record)
                return b.fail("42601", "a column definition list is required for functions returning \"record\"", f.loc);
            // A Lua function's table names its fields by these, before an alias renames them.
            if (fn.funcs.size() == 1 && e.functions[0]->k == bound::kind::call &&
                static_cast<const bound::call&>(*e.functions[0]).func &&
                static_cast<const bound::call&>(*e.functions[0]).func->routine)
                e.routine_names = e.names;
            if (fn.ordinality)
            {
                e.names.push_back("ordinality");
                e.types.push_back({types::int8, -1});
            }
            e.alias = fn.alias.present() ? fn.alias.name : (e.names.empty() ? "function" : e.names.front());
            // A function of one column takes the table alias as its column's name, as Postgres names it.
            if (fn.alias.present() && fn.funcs.size() == 1 && e.names.size() == 1u + (fn.ordinality ? 1u : 0u) && !named_out &&
                !e.record_columns)
                e.names[0] = fn.alias.name;
            for (size_t i = 0; i < fn.alias.columns.size() && i < e.names.size(); ++i)
                e.names[i] = fn.alias.columns[i];
            out = add(std::move(e));
            names.push_back({out, true, true});
            return true;
        }
        case ast::from_kind::join:
            return join(static_cast<const ast::join_ref&>(f), names, out);
        }
        return b.fail("XX000", "a FROM item the binder does not know", f.loc);
    }

    bool join(const ast::join_ref& j, std::vector<visible>& names, uint16_t& out)
    {
        std::vector<visible> left_names, right_names;
        uint16_t l = 0, r = 0;
        if (!item(*j.left, left_names, l))
            return false;
        // The right side of a LATERAL join sees the left; any side sees the outer levels.
        std::vector<visible> saved = sc.names;
        sc.names.insert(sc.names.end(), left_names.begin(), left_names.end());
        const bool ok = item(*j.right, right_names, r);
        sc.names = saved;
        if (!ok)
            return false;
        range_entry e;
        e.t = range_entry::type::join;
        e.left = l;
        e.right = r;
        e.jt = static_cast<range_entry::join_type>(j.t);
        // USING and NATURAL: the merged columns first, then the rest of each side, as Postgres orders them.
        std::vector<std::string> using_cols = j.using_cols;
        const range_entry& le = q.rtable[l];
        const range_entry& re = q.rtable[r];
        if (j.natural)
            for (const std::string& n : le.names)
                if (!n.empty() && std::find(re.names.begin(), re.names.end(), n) != re.names.end())
                    using_cols.push_back(n);
        std::set<uint16_t> used_l, used_r;
        bound::expr_ptr quals;
        for (const std::string& n : using_cols)
        {
            const auto find = [&](const range_entry& x) -> int {
                int at = -1;
                for (size_t i = 0; i < x.names.size(); ++i)
                    if (x.names[i] == n || (b.cx().mysql && fold_equal(x.names[i], n)))
                    {
                        if (at >= 0)
                            return -2;
                        at = static_cast<int>(i);
                    }
                return at;
            };
            const int la = find(le), ra = find(re);
            if (la == -2 || ra == -2)
                return b.fail("42702", "common column name \"" + n + "\" appears more than once in " +
                                           (la == -2 ? "left" : "right") + " table", j.loc);
            if (la < 0 || ra < 0)
                return b.fail("42703", "column \"" + n + "\" specified in USING clause does not exist in " +
                                           (la < 0 ? "left" : "right") + " table", j.loc);
            used_l.insert(static_cast<uint16_t>(la));
            used_r.insert(static_cast<uint16_t>(ra));
            e.names.push_back(n);
            e.join_from.push_back({static_cast<uint16_t>(la + 1), static_cast<uint16_t>(ra + 1)});
            // The merged column's type is the sides' common one.
            type_ref t = le.types[static_cast<size_t>(la)];
            if (t.oid != re.types[static_cast<size_t>(ra)].oid)
                t = can_coerce(re.types[static_cast<size_t>(ra)].oid, t.oid, cast_context::implicit) ? t : re.types[static_cast<size_t>(ra)];
            e.types.push_back(t);
            // ON l.n = r.n for each, ANDed.
            bound::expr_ptr lc = make<bound::column>(), rc = make<bound::column>();
            auto& lcc = static_cast<bound::column&>(*lc);
            lcc.rte = l;
            lcc.attno = static_cast<uint16_t>(la + 1);
            lcc.type = le.types[static_cast<size_t>(la)];
            auto& rcc = static_cast<bound::column&>(*rc);
            rcc.rte = r;
            rcc.attno = static_cast<uint16_t>(ra + 1);
            rcc.type = re.types[static_cast<size_t>(ra)];
            // A join side that is itself a join names its columns through it; the planner looks through.
            bound::expr_ptr eq;
            if (!equals(std::move(lc), std::move(rc), j.loc, eq))
                return false;
            if (!quals)
                quals = std::move(eq);
            else
            {
                auto a = make<bound::list>(bound::kind::and_);
                a->type = {types::bool_, -1};
                a->args.push_back(std::move(quals));
                a->args.push_back(std::move(eq));
                quals = std::move(a);
            }
        }
        for (size_t i = 0; i < le.names.size(); ++i)
            if (!used_l.count(static_cast<uint16_t>(i)))
            {
                e.names.push_back(le.names[i]);
                e.types.push_back(le.types[i]);
                e.join_from.push_back({static_cast<uint16_t>(i + 1), 0});
            }
        for (size_t i = 0; i < re.names.size(); ++i)
            if (!used_r.count(static_cast<uint16_t>(i)))
            {
                e.names.push_back(re.names[i]);
                e.types.push_back(re.types[i]);
                e.join_from.push_back({0, static_cast<uint16_t>(i + 1)});
            }
        if (j.on)
        {
            scope on_scope = sc;
            on_scope.names.insert(on_scope.names.end(), left_names.begin(), left_names.end());
            on_scope.names.insert(on_scope.names.end(), right_names.begin(), right_names.end());
            if (!b.expr(*j.on, on_scope, place::join_on, quals) || !b.boolean(quals, "JOIN/ON", j.on->loc))
                return false;
        }
        e.quals = std::move(quals);
        e.alias = j.alias.present() ? j.alias.name : (j.using_alias.empty() ? std::string() : j.using_alias);
        out = add(std::move(e));
        // The join's own columns are reached unqualified (its merged ones once); its sides by their aliases.
        names.push_back({out, !q.rtable[out].alias.empty(), true});
        for (visible v : left_names)
        {
            v.by_columns = false;
            names.push_back(v);
        }
        for (visible v : right_names)
        {
            v.by_columns = false;
            names.push_back(v);
        }
        return true;
    }

    bool equals(bound::expr_ptr l, bound::expr_ptr r, ast::loc_t loc, bound::expr_ptr& out)
    {
        resolved res;
        db_error e;
        if (!resolve_operator("=", l->type.oid, r->type.oid, res, e))
            return b.fail("42883", e.message, loc);
        auto c = make<bound::call>();
        c->func = res.func;
        c->op = "=";
        c->type = res.result;
        c->loc = loc;
        c->args.push_back(std::move(l));
        c->args.push_back(std::move(r));
        out = std::move(c);
        return true;
    }
};

// A bound expression about to go: the aggregates and sublinks it registered while it was bound go from `q`'s lists.
void forget_bound(query& q, const bound::expr& e)
{
    const std::function<void(const bound::expr&)> forget = [&](const bound::expr& x) {
        if (x.k == bound::kind::aggregate)
            std::erase(q.aggregates, &static_cast<const bound::aggregate&>(x));
        if (x.k == bound::kind::sublink)
            std::erase(q.sublinks, static_cast<const bound::sublink&>(x).sub.get());
        detail::each_child(x, forget);
    };
    forget(e);
    for (size_t k = 0; k < q.aggregates.size(); ++k)
        q.aggregates[k]->index = static_cast<uint16_t>(k);
}

// The target index of `e` in `q` (a structurally equal one), adding it as a junk target when it is not there.
uint16_t target_of(query& q, bound::expr_ptr e, std::string name)
{
    for (size_t i = 0; i < q.targets.size(); ++i)
        // ORDER BY x COLLATE "C" is not the target x of its column's collation, as Postgres' equal() sees the COLLATE.
        if (same(*q.targets[i].e, *e) && q.targets[i].e->type.coll == e->type.coll)
        {
            forget_bound(q, *e);
            return static_cast<uint16_t>(i);
        }
    target_entry t;
    t.e = std::move(e);
    t.name = std::move(name);
    t.junk = true;
    q.targets.push_back(std::move(t));
    return static_cast<uint16_t>(q.targets.size() - 1);
}

// A WITH RECURSIVE's names as its queries read them, walked as Postgres' makeDependencyGraph and
// checkWellFormedRecursion walk the raw tree: which item reads which, and where an item reads itself.
struct recursion_walk
{
    enum class context : uint8_t { ok, nonrecursive, sublink, outer_join, intersect, except_ };

    const std::vector<ast::cte>& items;
    size_t cur{0};
    bool checking{false};
    std::vector<std::vector<std::string>> inner;   // the names of the WITHs inside, which hide an item's
    std::vector<std::vector<size_t>> deps;
    std::vector<bool> self;
    context ctx{context::ok};
    int refs{0};
    std::string error;
    ast::loc_t error_loc{0};

    explicit recursion_walk(const std::vector<ast::cte>& c) : items(c), deps(c.size()), self(c.size(), false) {}

    bool table(const ast::table_ref& t)
    {
        for (const ast::expr_ptr& a : t.sample_args)
            if (!expr(a.get()))
                return false;
        if (t.name.parts.size() != 1)
            return true;
        const std::string& n = t.name.parts[0];
        for (const auto& names : inner)
            if (std::find(names.begin(), names.end(), n) != names.end())
                return true;
        if (checking)
        {
            if (n != items[cur].name)
                return true;
            static constexpr const char* where[] = {nullptr, "its non-recursive term", "a subquery", "an outer join",
                                                    "INTERSECT", "EXCEPT"};
            if (ctx != context::ok)
                error = "recursive reference to query \"" + n + "\" must not appear within " +
                        where[static_cast<int>(ctx)];
            else if (++refs > 1)
                error = "recursive reference to query \"" + n + "\" must not appear more than once";
            error_loc = t.loc;
            return error.empty();
        }
        for (size_t i = 0; i < items.size(); ++i)
            if (items[i].name == n)
            {
                if (i == cur)
                    self[i] = true;
                else if (std::find(deps[cur].begin(), deps[cur].end(), i) == deps[cur].end())
                    deps[cur].push_back(i);
                break;
            }
        return true;
    }

    bool exprs(const std::vector<ast::expr_ptr>& v)
    {
        for (const ast::expr_ptr& e : v)
            if (!expr(e.get()))
                return false;
        return true;
    }

    bool sorts(const std::vector<ast::sort_by>& v)
    {
        for (const ast::sort_by& o : v)
            if (!expr(o.e.get()))
                return false;
        return true;
    }

    bool window(const ast::window_def& w)
    {
        return exprs(w.partition) && sorts(w.order) && expr(w.start.offset.get()) && expr(w.end.offset.get());
    }

    bool expr(const ast::expr* e)
    {
        if (!e)
            return true;
        using K = ast::expr_kind;
        switch (e->kind)
        {
        case K::op:
        {
            const auto& o = static_cast<const ast::op_expr&>(*e);
            return expr(o.left.get()) && expr(o.right.get());
        }
        case K::and_:
        case K::or_:
        case K::not_: return exprs(static_cast<const ast::bool_expr&>(*e).args);
        case K::func:
        {
            const auto& f = static_cast<const ast::func_call&>(*e);
            return exprs(f.args) && sorts(f.agg_order) && expr(f.filter.get()) && (!f.over || window(*f.over));
        }
        case K::cast: return expr(static_cast<const ast::cast_expr&>(*e).arg.get());
        case K::case_:
        {
            const auto& c = static_cast<const ast::case_expr&>(*e);
            if (!expr(c.arg.get()))
                return false;
            for (const auto& [w, t] : c.whens)
                if (!expr(w.get()) || !expr(t.get()))
                    return false;
            return expr(c.otherwise.get());
        }
        case K::sublink:
        {
            // A subquery stands apart from the query around it, whatever that one's context.
            const auto& l = static_cast<const ast::sublink_expr&>(*e);
            const context saved = ctx;
            ctx = context::sublink;
            const bool ok = !l.sub || select(*l.sub);
            ctx = saved;
            return ok && expr(l.test.get());
        }
        case K::in_list:
        {
            const auto& i = static_cast<const ast::in_expr&>(*e);
            return expr(i.arg.get()) && exprs(i.list);
        }
        case K::between:
        {
            const auto& b = static_cast<const ast::between_expr&>(*e);
            return expr(b.arg.get()) && expr(b.low.get()) && expr(b.high.get());
        }
        case K::null_test:
        case K::bool_test: return expr(static_cast<const ast::test_expr&>(*e).arg.get());
        case K::distinct:
        {
            const auto& d = static_cast<const ast::distinct_expr&>(*e);
            return expr(d.left.get()) && expr(d.right.get());
        }
        case K::like:
        {
            const auto& l = static_cast<const ast::like_expr&>(*e);
            return expr(l.arg.get()) && expr(l.pattern.get()) && expr(l.escape.get());
        }
        case K::any_all:
        {
            const auto& a = static_cast<const ast::any_all_expr&>(*e);
            return expr(a.left.get()) && expr(a.right.get());
        }
        case K::array:
        case K::row: return exprs(static_cast<const ast::list_expr&>(*e).items);
        case K::subscript:
        {
            const auto& s = static_cast<const ast::subscript_expr&>(*e);
            return expr(s.arg.get()) && expr(s.lower.get()) && expr(s.upper.get());
        }
        case K::field: return expr(static_cast<const ast::field_expr&>(*e).arg.get());
        case K::collate: return expr(static_cast<const ast::collate_expr&>(*e).arg.get());
        case K::at_time_zone:
        {
            const auto& z = static_cast<const ast::zone_expr&>(*e);
            return expr(z.arg.get()) && expr(z.zone.get());
        }
        default: return true;
        }
    }

    bool from(const ast::from_item& f)
    {
        switch (f.kind)
        {
        case ast::from_kind::table: return table(static_cast<const ast::table_ref&>(f));
        case ast::from_kind::subselect:
        {
            const auto& s = static_cast<const ast::subselect_ref&>(f);
            return !s.sub || select(*s.sub);
        }
        case ast::from_kind::function: return exprs(static_cast<const ast::function_ref&>(f).funcs);
        case ast::from_kind::join: break;
        }
        const auto& j = static_cast<const ast::join_ref&>(f);
        const context saved = ctx;
        const auto outer = [&] {
            if (saved == context::ok)
                ctx = context::outer_join;
        };
        bool ok = true;
        switch (j.t)
        {
        case ast::join_ref::type::inner:
        case ast::join_ref::type::cross: ok = from(*j.left) && from(*j.right); break;
        case ast::join_ref::type::left:
            ok = from(*j.left);
            outer();
            ok = ok && from(*j.right);
            break;
        case ast::join_ref::type::full:
            outer();
            ok = from(*j.left) && from(*j.right);
            break;
        case ast::join_ref::type::right:
            outer();
            ok = from(*j.left);
            ctx = saved;
            ok = ok && from(*j.right);
            break;
        }
        ctx = saved;
        return ok && expr(j.on.get());
    }

    bool targets(const std::vector<ast::target>& v)
    {
        for (const ast::target& t : v)
            if (!expr(t.value.get()))
                return false;
        return true;
    }

    bool groups(const std::vector<ast::grouping>& v)
    {
        for (const ast::grouping& g : v)
            if (!expr(g.e.get()) || !groups(g.items))
                return false;
        return true;
    }

    // A SELECT's parts, without its WITH.
    bool body(const ast::select_stmt& s)
    {
        if (!exprs(s.distinct_on) || !targets(s.targets))
            return false;
        for (const ast::from_ptr& f : s.from)
            if (!from(*f))
                return false;
        if (!expr(s.where.get()) || !groups(s.group_by) || !expr(s.having.get()))
            return false;
        for (const ast::window_def& w : s.windows)
            if (!window(w))
                return false;
        for (const auto& row : s.values)
            if (!exprs(row))
                return false;
        if (!sorts(s.order_by) || !expr(s.limit.get()) || !expr(s.offset.get()))
            return false;
        return (!s.left || select(*s.left)) && (!s.right || select(*s.right));
    }

    // checkWellFormedSelectStmt: below INTERSECT ALL or EXCEPT a reference cannot be read round by round.
    bool set_operands(const ast::select_stmt& s)
    {
        const context saved = ctx;
        if (saved != context::ok || s.t != ast::select_stmt::type::set_op || s.op == ast::select_stmt::set_op::union_)
            return body(s);
        const bool except_ = s.op == ast::select_stmt::set_op::except;
        if (s.set_all)
            ctx = except_ ? context::except_ : context::intersect;
        bool ok = !s.left || select(*s.left);
        if (except_)
            ctx = context::except_;
        ok = ok && (!s.right || select(*s.right));
        ctx = saved;
        return ok && sorts(s.order_by) && expr(s.limit.get()) && expr(s.offset.get());
    }

    // A WITH inside: its names hide the items' for what they cover, all at once when recursive, else one by one.
    template <class F>
    bool with(const ast::with_clause& w, F&& then)
    {
        inner.emplace_back();
        if (w.recursive)
            for (const ast::cte& c : w.ctes)
                inner.back().push_back(c.name);
        for (const ast::cte& c : w.ctes)
        {
            if (c.query && !statement(*c.query))
            {
                inner.pop_back();
                return false;
            }
            if (!w.recursive)
                inner.back().push_back(c.name);
        }
        const bool ok = then();
        inner.pop_back();
        return ok;
    }

    bool select(const ast::select_stmt& s)
    {
        const auto rest = [&] { return checking ? set_operands(s) : body(s); };
        return s.with ? with(*s.with, rest) : rest();
    }

    bool returning(const ast::returning_list& r) { return targets(r.targets); }

    bool sets(const std::vector<ast::set_clause>& v)
    {
        for (const ast::set_clause& c : v)
        {
            for (const auto& ind : c.indirection)
                if (!exprs(ind))
                    return false;
            if (!expr(c.value.get()))
                return false;
        }
        return true;
    }

    bool statement(const ast::statement& st)
    {
        switch (st.kind)
        {
        case ast::stmt_kind::select:
        {
            const auto& s = static_cast<const ast::select_statement&>(st);
            return !s.select || select(*s.select);
        }
        case ast::stmt_kind::insert:
        {
            const auto& i = static_cast<const ast::insert_statement&>(st);
            const auto rest = [&] {
                if ((i.source && !select(*i.source)) || !returning(i.returning))
                    return false;
                return !i.conflict || (expr(i.conflict->target_where.get()) && sets(i.conflict->set) &&
                                       expr(i.conflict->where.get()));
            };
            return i.with ? with(*i.with, rest) : rest();
        }
        case ast::stmt_kind::update:
        {
            const auto& u = static_cast<const ast::update_statement&>(st);
            const auto rest = [&] {
                for (const ast::from_ptr& f : u.from)
                    if (!from(*f))
                        return false;
                return sets(u.set) && expr(u.where.get()) && returning(u.returning);
            };
            return u.with ? with(*u.with, rest) : rest();
        }
        case ast::stmt_kind::delete_:
        {
            const auto& d = static_cast<const ast::delete_statement&>(st);
            const auto rest = [&] {
                for (const ast::from_ptr& f : d.using_)
                    if (!from(*f))
                        return false;
                return expr(d.where.get()) && returning(d.returning);
            };
            return d.with ? with(*d.with, rest) : rest();
        }
        default: return true;
        }
    }
};

}   // namespace

// ── SELECT ──────────────────────────────────────────────────────────────────

bool binder::with_clause(const ast::with_clause& w, scope& sc, query& q, bool top)
{
    const auto rename = [&](const ast::cte& c, query& cq) {
        const size_t have = static_cast<size_t>(
            std::count_if(cq.targets.begin(), cq.targets.end(), [](const target_entry& t) { return !t.junk; }));
        if (c.columns.size() > have)
            return fail("42P10", "WITH query \"" + c.name + "\" has " + std::to_string(have) +
                                     " columns available but " + std::to_string(c.columns.size()) + " columns specified",
                        c.loc);
        for (size_t i = 0; i < c.columns.size(); ++i)
        {
            size_t seen = 0;
            for (target_entry& t : cq.targets)
                if (!t.junk && seen++ == i)
                    t.name = c.columns[i];
        }
        return true;
    };
    // WITH RECURSIVE: which items read themselves, an order with no forward reference, and each recursion's form.
    const size_t n = w.ctes.size();
    std::vector<size_t> order(n);
    std::iota(order.begin(), order.end(), size_t{0});
    std::vector<bool> self(n, false);
    if (w.recursive)
    {
        recursion_walk rw(w.ctes);
        for (rw.cur = 0; rw.cur < n; ++rw.cur)
            if (w.ctes[rw.cur].query)
                rw.statement(*w.ctes[rw.cur].query);
        std::vector<std::vector<size_t>> deps = rw.deps;
        for (size_t i = 0; i < n; ++i)
        {
            size_t j = i;
            while (j < n && !deps[order[j]].empty())
                ++j;
            if (j >= n)
                return fail("0A000", "mutual recursion between WITH items is not implemented", w.ctes[order[i]].loc);
            std::swap(order[i], order[j]);
            for (size_t k = i + 1; k < n; ++k)
                std::erase(deps[order[k]], order[i]);
        }
        self = rw.self;
        rw.checking = true;
        for (const size_t k : order)
        {
            if (!self[k])
                continue;
            const ast::cte& c = w.ctes[k];
            if (c.query->kind != ast::stmt_kind::select)
                return fail("42P19", "recursive query \"" + c.name + "\" must not contain data-modifying statements",
                            c.loc);
            const ast::select_stmt& rs = *static_cast<const ast::select_statement&>(*c.query).select;
            if (rs.t != ast::select_stmt::type::set_op || rs.op != ast::select_stmt::set_op::union_)
                return fail("42P19", "recursive query \"" + c.name +
                                         "\" does not have the form non-recursive-term UNION [ALL] recursive-term",
                            c.loc);
            rw.cur = k;
            rw.inner.clear();
            rw.refs = 0;
            if (rs.with)
            {
                rw.ctx = recursion_walk::context::sublink;
                for (const ast::cte& ic : rs.with->ctes)
                    if (ic.query && !rw.statement(*ic.query))
                        return fail("42P19", rw.error, rw.error_loc);
            }
            if (!rs.order_by.empty())
                return fail("0A000", "ORDER BY in a recursive query is not implemented", rs.order_by[0].e->loc);
            if (rs.offset)
                return fail("0A000", "OFFSET in a recursive query is not implemented", rs.offset->loc);
            if (rs.limit)
                return fail("0A000", "LIMIT in a recursive query is not implemented", rs.limit->loc);
            if (!rs.locks.empty())
                return fail("0A000", "FOR UPDATE/SHARE in a recursive query is not implemented", 0);
            rw.ctx = recursion_walk::context::nonrecursive;
            if (!rw.select(*rs.left))
                return fail("42P19", rw.error, rw.error_loc);
            rw.ctx = recursion_walk::context::ok;
            rw.refs = 0;
            if (!rw.select(*rs.right))
                return fail("42P19", rw.error, rw.error_loc);
        }
    }
    // Without RECURSIVE a WITH item reads only those before it; itself and the later ones, for the message.
    m_future_ctes.emplace_back();
    struct pop_future
    {
        std::vector<std::vector<std::string>>& v;
        ~pop_future() { v.pop_back(); }
    } pop{m_future_ctes};
    for (const size_t at : order)
    {
        const ast::cte& written = w.ctes[at];
        const ast::cte* cp = &written;
        m_future_ctes.back().clear();
        if (!w.recursive)
            for (size_t k = at; k < n; ++k)
                m_future_ctes.back().push_back(w.ctes[k].name);
        if (written.cycle)
        {
            // The cycle mark's type comes first, as analyzeCTE takes it: the values' common type, with = and <>.
            bound::expr_ptr to, dflt;
            query dq;
            scope es;
            es.q = &dq;
            ast::constant t_true, t_false;
            t_true.t = t_false.t = ast::constant::type::boolean;
            t_true.value = "t";
            t_false.value = "f";
            if (!expr(written.cycle->to ? *written.cycle->to : t_true, es, place::target, to) ||
                !expr(written.cycle->dflt ? *written.cycle->dflt : t_false, es, place::target, dflt))
                return false;
            type_ref mt;
            if (!unify({to.get(), dflt.get()}, {&to, &dflt}, mt, "CYCLE", written.cycle->loc) || !equality(mt.oid, 0))
                return false;
            resolved r;
            db_error e;
            if (!resolve_operator("<>", mt.oid, mt.oid, r, e))
                return fail("42883", "could not identify an inequality operator for type " + format_type(mt.oid, -1), 0);
            m_cycle_type = format_type(mt.oid, -1);
            m_cycle_mark = mt;
        }
        // The columns SEARCH and CYCLE add, in Postgres' order.
        std::vector<std::pair<std::string, type_ref>> added;
        if (written.search)
            added.emplace_back(written.search->set,
                               type_ref{written.search->breadth ? types::record : type_oid{2287}, -1});
        if (written.cycle)
        {
            added.emplace_back(written.cycle->mark, m_cycle_mark);
            added.emplace_back(written.cycle->path, type_ref{type_oid{2287}, -1});
        }
        if (written.search || written.cycle)
        {
            // Bound as written first, for its errors at their places and its columns' names; then again rewritten.
            const ast::select_stmt* cs = written.query->kind == ast::stmt_kind::select
                                             ? static_cast<const ast::select_statement&>(*written.query).select.get()
                                             : nullptr;
            ast::with_clause one;
            one.recursive = w.recursive;
            one.ctes.emplace_back();
            ast::cte& alone = one.ctes.back();
            alone.name = written.name;
            alone.columns = written.columns;
            alone.loc = written.loc;
            // Borrowed for the first binding and given back after it.
            alone.query = std::move(const_cast<ast::cte&>(written).query);
            const size_t before = q.ctes.size();
            m_written_added = added;
            const bool bound_ok = with_clause(one, sc, q, top);
            m_written_added.clear();
            const_cast<ast::cte&>(written).query = std::move(alone.query);
            if (!bound_ok)
                return false;
            std::vector<std::string> names;
            for (const target_entry& t : q.ctes.back().q->targets)
                if (!t.junk)
                    names.push_back(t.name);
            q.ctes.resize(before);
            sc.ctes = &q.ctes;
            if (!self[at])
                return fail("42601", "WITH query is not recursive", written.loc);
            if (cs->left->t == ast::select_stmt::type::set_op)
                return fail("0A000", "with a SEARCH or CYCLE clause, the left side of the UNION must be a SELECT", 0);
            if (cs->right->t == ast::select_stmt::type::set_op)
                return fail("42601", "with a SEARCH or CYCLE clause, the right side of the UNION must be a SELECT", 0);
            if (!search_cycle(written, names, cp))
                return false;
        }
        const ast::cte& c = *cp;
        cte_entry ce;
        ce.name = c.name;
        ce.materialize = c.materialized == ast::cte::mat::yes;
        sc.ctes = &q.ctes;
        if (c.query->kind != ast::stmt_kind::select)
        {
            // A change: run once, to its end, before the statement, its RETURNING rows what the name reads.
            if (!top)
                return fail("0A000", "WITH clause containing a data-modifying statement must be at the top level",
                            c.loc);
            bool ok = false;
            switch (c.query->kind)
            {
            case ast::stmt_kind::insert: ok = insert(static_cast<const ast::insert_statement&>(*c.query), ce.q, &sc); break;
            case ast::stmt_kind::update: ok = update(static_cast<const ast::update_statement&>(*c.query), ce.q, &sc); break;
            case ast::stmt_kind::delete_: ok = remove(static_cast<const ast::delete_statement&>(*c.query), ce.q, &sc); break;
            default: return fail("0A000", "this statement is not allowed in WITH", c.loc);
            }
            if (!ok)
                return false;
            for (size_t i = 0; i < c.columns.size() && i < ce.q->returning.size(); ++i)
                ce.q->returning[i].name = c.columns[i];
            ce.materialize = true;
            q.ctes.push_back(std::move(ce));
            continue;
        }
        const ast::select_stmt& cs = *static_cast<const ast::select_statement&>(*c.query).select;
        if (self[at])
        {
            ce.added = std::exchange(m_written_added, {});
            if (cp != &written)
                ce.hidden = static_cast<uint16_t>(added.size());
            // The non-recursive term first: its columns are what the recursive term reads of the CTE. The UNION's
            // own WITH covers it too, bound here for it alone and again with the whole.
            query wq;
            scope ws;
            ws.q = &wq;
            ws.outer = &sc;
            if (cs.with && !with_clause(*cs.with, ws, wq, false))
                return false;
            if (!select(*cs.left, &sc, ce.q, cs.with ? &ws : nullptr))
                return false;
            if (!rename(c, *ce.q))
                return false;
            ce.recursive = true;
            ce.materialize = true;
            q.ctes.push_back(std::move(ce));
            sc.ctes = &q.ctes;
            std::unique_ptr<query> whole;
            m_recursive_terms.push_back(&q.ctes.back());
            const bool bound = select(cs, &sc, whole);
            m_recursive_terms.pop_back();
            if (!bound)
                return false;
            if (!rename(c, *whole))
                return false;
            const query& first = *q.ctes.back().q;
            for (size_t i = 0, j = 0; i < whole->targets.size() && j < first.targets.size(); ++i, ++j)
            {
                const type_ref a = first.targets[j].e->type, b = whole->targets[i].e->type;
                if (a != b)
                    return fail("42804", "recursive query \"" + c.name + "\" column " + std::to_string(i + 1) +
                                             " has type " + format_type(a.oid, a.typmod) +
                                             " in non-recursive term but type " + format_type(b.oid, b.typmod) +
                                             " overall",
                                first.targets[j].e->loc, "Cast the output of the non-recursive term to the correct type.");
            }
            q.ctes.back().q = std::move(whole);
            continue;
        }
        if (!select(cs, &sc, ce.q))
            return false;
        if (!rename(c, *ce.q))
            return false;
        q.ctes.push_back(std::move(ce));
    }
    sc.ctes = &q.ctes;
    return true;
}

namespace
{

std::string quoted(std::string_view n)
{
    std::string o = "\"";
    for (const char ch : n)
        o += ch == '"' ? std::string("\"\"") : std::string(1, ch);
    return o + "\"";
}

std::string quoted_list(const std::vector<std::string>& v)
{
    std::string o;
    for (const std::string& n : v)
        o += (o.empty() ? "" : ", ") + quoted(n);
    return o;
}

// The name the recursive term reads its own query by, in its FROM: the alias, or the name itself.
const std::string* self_reference(const ast::from_item& f, const std::string& name)
{
    if (f.kind == ast::from_kind::table)
    {
        const auto& t = static_cast<const ast::table_ref&>(f);
        if (t.name.parts.size() == 1 && t.name.parts[0] == name)
            return t.alias.present() ? &t.alias.name : &t.name.parts[0];
    }
    else if (f.kind == ast::from_kind::join)
    {
        const auto& j = static_cast<const ast::join_ref&>(f);
        if (const std::string* r = self_reference(*j.left, name))
            return r;
        return self_reference(*j.right, name);
    }
    return nullptr;
}

}   // namespace

bool binder::search_cycle(const ast::cte& c, const std::vector<std::string>& names, const ast::cte*& out)
{
    const auto has = [&](const std::string& n) { return std::find(names.begin(), names.end(), n) != names.end(); };
    if (const ast::cte_search* s = c.search.get())
    {
        std::vector<std::string> seen;
        for (const std::string& n : s->by)
        {
            if (!has(n))
                return fail("42601", "search column \"" + n + "\" not in WITH query column list", s->loc);
            if (std::find(seen.begin(), seen.end(), n) != seen.end())
                return fail("42701", "search column \"" + n + "\" specified more than once", s->loc);
            seen.push_back(n);
        }
        if (has(s->set))
            return fail("42601", "search sequence column name \"" + s->set + "\" already used in WITH query column list",
                        s->loc);
    }
    if (const ast::cte_cycle* y = c.cycle.get())
    {
        std::vector<std::string> seen;
        for (const std::string& n : y->cols)
        {
            if (!has(n))
                return fail("42601", "cycle column \"" + n + "\" not in WITH query column list", y->loc);
            if (std::find(seen.begin(), seen.end(), n) != seen.end())
                return fail("42701", "cycle column \"" + n + "\" specified more than once", y->loc);
            seen.push_back(n);
        }
        if (has(y->mark))
            return fail("42601", "cycle mark column name \"" + y->mark + "\" already used in WITH query column list",
                        y->loc);
        if (has(y->path))
            return fail("42601", "cycle path column name \"" + y->path + "\" already used in WITH query column list",
                        y->loc);
        if (y->mark == y->path)
            return fail("42601", "cycle mark column name and cycle path column name are the same", y->loc);
    }
    if (c.search && c.cycle)
    {
        if (c.search->set == c.cycle->mark)
            return fail("42601", "search sequence column name and cycle mark column name are the same", c.search->loc);
        if (c.search->set == c.cycle->path)
            return fail("42601", "search sequence column name and cycle path column name are the same", c.search->loc);
    }
    const ast::select_stmt& cs = *static_cast<const ast::select_statement&>(*c.query).select;
    // The recursive term with the added columns of the round before beside its own targets.
    std::vector<ast::statement_ptr> parsed;
    ast::parse_error pe;
    if (!ast::parse(ast::to_sql(*cs.right), parsed, pe) || parsed.size() != 1 ||
        parsed[0]->kind != ast::stmt_kind::select)
        return fail("XX000", "the recursive term of \"" + c.name + "\" did not read back", c.loc);
    ast::select_stmt& right = *static_cast<ast::select_statement&>(*parsed[0]).select;
    // A WITH of the recursive term's own that takes the name hides the query from it.
    const bool hidden = right.with && std::any_of(right.with->ctes.begin(), right.with->ctes.end(),
                                                  [&](const ast::cte& w) { return w.name == c.name; });
    const std::string* self = nullptr;
    for (const ast::from_ptr& f : right.from)
        if (!self && f && !hidden)
            self = self_reference(*f, c.name);
    if (!self)
        return fail("0A000", "with a SEARCH or CYCLE clause, the recursive reference to WITH query \"" + c.name +
                                 "\" must be at the top level of its right-hand SELECT", 0);
    std::vector<std::string> added;
    if (c.search)
        added.push_back(c.search->set);
    if (c.cycle)
    {
        added.push_back(c.cycle->mark);
        added.push_back(c.cycle->path);
    }
    std::string extra;
    for (const std::string& a : added)
        extra += (extra.empty() ? "SELECT " : ", ") + quoted(*self) + "." + quoted(a);
    std::vector<ast::statement_ptr> extra_parsed;
    if (!ast::parse(extra, extra_parsed, pe) || extra_parsed.size() != 1)
        return fail("XX000", "the recursive term of \"" + c.name + "\" did not read back", c.loc);
    for (ast::target& t : static_cast<ast::select_statement&>(*extra_parsed[0]).select->targets)
        right.targets.push_back(std::move(t));
    const std::string cols = quoted_list(names);
    std::vector<std::string> all = names;
    all.insert(all.end(), added.begin(), added.end());
    std::string first = "SELECT " + cols, next = "SELECT " + cols;
    if (const ast::cte_search* s = c.search.get())
    {
        const std::string row = "ROW(" + quoted_list(s->by) + ")";
        if (s->breadth)
        {
            first += ", ROW(0::int8, " + quoted_list(s->by) + ")";
            next += ", ROW((" + quoted(s->set) + ").f1 + 1, " + quoted_list(s->by) + ")";
        }
        else
        {
            first += ", ARRAY[" + row + "]";
            next += ", " + quoted(s->set) + " || ARRAY[" + row + "]";
        }
    }
    std::string where;
    if (const ast::cte_cycle* y = c.cycle.get())
    {
        const std::string to = y->to ? "CAST((" + ast::to_sql(*y->to) + ") AS " + m_cycle_type + ")" : "true";
        const std::string dflt = y->dflt ? "CAST((" + ast::to_sql(*y->dflt) + ") AS " + m_cycle_type + ")" : "false";
        const std::string row = "ROW(" + quoted_list(y->cols) + ")";
        first += ", " + dflt + ", ARRAY[" + row + "]";
        next += ", CASE WHEN " + row + " = ANY (" + quoted(y->path) + ") THEN " + to + " ELSE " + dflt + " END, " +
                quoted(y->path) + " || ARRAY[" + row + "]";
        where = " WHERE " + quoted(y->mark) + " <> " + to;
    }
    const std::string text = "WITH RECURSIVE " + quoted(c.name) + "(" + quoted_list(all) + ") AS (" + first +
                             " FROM (" + ast::to_sql(*cs.left) + ") AS \"*TLOCRN*\"(" + cols + ") UNION " +
                             (cs.set_all ? "ALL " : "") + next + " FROM (" + ast::to_sql(right) + ") AS \"*TROCRN*\"(" +
                             quoted_list(all) + ")" + where + ") SELECT 1";
    std::vector<ast::statement_ptr> whole;
    if (!ast::parse(text, whole, pe) || whole.size() != 1 || whole[0]->kind != ast::stmt_kind::select)
        return fail("XX000", "the SEARCH or CYCLE clause of \"" + c.name + "\" did not read back", c.loc);
    ast::cte& r = static_cast<ast::select_statement&>(*whole[0]).select->with->ctes.front();
    r.loc = c.loc;
    r.materialized = c.materialized;
    m_rewritten.push_back(std::move(whole[0]));
    out = &r;
    return true;
}

bool binder::select(const ast::select_stmt& s, scope* outer, std::unique_ptr<query>& out, const scope* cte_up)
{
    const bool set_leaf = std::exchange(m_set_leaf, false);
    const bool insert_leaf = std::exchange(m_insert_leaf, false);
    auto q = std::make_unique<query>();
    scope sc;
    sc.q = q.get();
    sc.outer = outer;
    sc.cte_up = cte_up;
    // The windows of this level are its own; an outer level's pending ones wait until this one is done.
    std::vector<const ast::window_def*> saved_windows;
    saved_windows.swap(m_pending_windows);
    // An aggregate around a sub-select does not hold the sub-select's own calls: Postgres binds it as a level of its own.
    struct restore
    {
        binder& b;
        std::vector<const ast::window_def*>& saved;
        uint32_t srfs;
        bool in_aggregate;
        ~restore()
        {
            b.m_pending_windows.swap(saved);
            b.m_srfs = srfs;
            b.m_in_aggregate = in_aggregate;
        }
    } r{*this, saved_windows, m_srfs, std::exchange(m_in_aggregate, false)};

    // WITH: each query bound in order, later ones seeing earlier ones.
    if (s.with)
    {
        if (!with_clause(*s.with, sc, *q, !outer && !cte_up))
            return false;
    }
    else if (outer)
        sc.ctes = nullptr;

    if (s.t == ast::select_stmt::type::values)
    {
        q->cmd = query::command::values;
        range_entry e;
        e.t = range_entry::type::values;
        e.alias = "*VALUES*";
        size_t width = 0;
        for (const auto& row : s.values)
        {
            if (width && row.size() != width)
                return fail("42601", "VALUES lists must all be the same length", s.loc);
            width = row.size();
            std::vector<bound::expr_ptr> brow;
            for (const auto& x : row)
            {
                bound::expr_ptr b;
                if (!expr(*x, sc, place::values, b))
                    return false;
                brow.push_back(std::move(b));
            }
            e.values.push_back(std::move(brow));
        }
        // Each column takes the rows' common type.
        for (size_t c = 0; c < width; ++c)
        {
            std::vector<bound::expr*> es;
            std::vector<bound::expr_ptr*> slots;
            for (auto& row : e.values)
            {
                es.push_back(row[c].get());
                slots.push_back(&row[c]);
            }
            type_ref t;
            if (!unify(es, slots, t, "VALUES", s.loc))
                return false;
            e.names.push_back("column" + std::to_string(c + 1));
            e.types.push_back(t);
        }
        const uint16_t rte = static_cast<uint16_t>(q->rtable.size());
        q->rtable.push_back(std::move(e));
        q->from.items.push_back(rte);
        for (size_t c = 0; c < width; ++c)
        {
            target_entry t;
            t.e = column_of(*q, rte, static_cast<uint16_t>(c + 1), 0, s.loc);
            t.name = q->rtable[rte].names[c];
            q->targets.push_back(std::move(t));
        }
    }
    else if (s.t == ast::select_stmt::type::set_op)
    {
        q->set_op = s.op;
        q->set_all = s.set_all;
        // Each side's unknown literals stay unknown until the sides' common type, as transformSetOperationTree.
        m_set_leaf = true;
        if (!select(*s.left, outer, q->set_left, &sc))
            return false;
        m_set_leaf = true;
        if (!select(*s.right, outer, q->set_right, &sc))
            return false;
        std::vector<target_entry*> lt, rt;
        for (auto& t : q->set_left->targets)
            if (!t.junk)
                lt.push_back(&t);
        for (auto& t : q->set_right->targets)
            if (!t.junk)
                rt.push_back(&t);
        const char* what = s.op == ast::select_stmt::set_op::union_ ? "UNION"
                           : s.op == ast::select_stmt::set_op::intersect ? "INTERSECT" : "EXCEPT";
        if (lt.size() != rt.size())
            return fail("42601", std::string("each ") + what + " query must have the same number of columns", s.loc);
        // The output is the left side's names over the sides' common types, as a range entry the ORDER BY reads.
        range_entry e;
        e.t = range_entry::type::subquery;
        e.alias = "*SELECT*";
        for (size_t i = 0; i < lt.size(); ++i)
        {
            type_ref t;
            if (!unify({lt[i]->e.get(), rt[i]->e.get()}, {&lt[i]->e, &rt[i]->e}, t, what, s.loc))
                return false;
            // A typmod both sides share stays, any other is dropped (select_common_typmod).
            t.typmod = lt[i]->e->type.typmod == rt[i]->e->type.typmod ? lt[i]->e->type.typmod : -1;
            e.names.push_back(lt[i]->name);
            e.types.push_back(t);
        }
        const uint16_t rte = static_cast<uint16_t>(q->rtable.size());
        q->rtable.push_back(std::move(e));
        for (size_t i = 0; i < lt.size(); ++i)
        {
            target_entry t;
            t.e = column_of(*q, rte, static_cast<uint16_t>(i + 1), 0, s.loc);
            t.name = q->rtable[rte].names[i];
            q->targets.push_back(std::move(t));
        }
        sc.names.push_back({rte, false, true});
    }
    else
    {
        // FROM: each item, then WHERE over all of them.
        from_binder fb{*this, sc, *q};
        for (const auto& f : s.from)
        {
            std::vector<visible> names;
            uint16_t rte = 0;
            if (!fb.item(*f, names, rte))
                return false;
            // Two items of one level with the same alias are an error, as in Postgres.
            for (const visible& v : names)
                if (v.by_alias && !q->rtable[v.rte].alias.empty())
                    for (const visible& w : sc.names)
                        if (w.by_alias && q->rtable[w.rte].alias == q->rtable[v.rte].alias)
                            return fail("42712", "table name \"" + q->rtable[v.rte].alias + "\" specified more than once",
                                        f->loc);
            sc.names.insert(sc.names.end(), names.begin(), names.end());
            q->from.items.push_back(rte);
        }
        // The target list, * expanded in the FROM's order, then WHERE, in Postgres' order (transformSelectStmt).
        for (const ast::target& t : s.targets)
        {
            const auto* c = t.value->kind == ast::expr_kind::column ? static_cast<const ast::column_ref*>(t.value.get())
                                                                     : nullptr;
            if ((c && !c->fields.empty() && c->fields.back() == "*") || t.value->kind == ast::expr_kind::star)
            {
                const std::string rel = c && c->fields.size() >= 2 ? c->fields[c->fields.size() - 2] : std::string();
                bool any = false;
                for (const visible& v : sc.names)
                {
                    if (rel.empty() ? !v.by_columns : (!v.by_alias || q->rtable[v.rte].alias != rel))
                        continue;
                    // A join's columns stand for its sides': * over a join gives its columns once.
                    const range_entry& re = q->rtable[v.rte];
                    for (size_t i = 0; i + re.hidden < re.names.size(); ++i)
                    {
                        if (re.names[i].empty())
                            continue;
                        target_entry te;
                        te.e = column_of(*q, v.rte, static_cast<uint16_t>(i + 1), 0, t.loc);
                        te.name = re.names[i];
                        if (re.t == range_entry::type::relation || (re.t == range_entry::type::subquery && re.view))
                        {
                            // A view's column is the view's, as Postgres' RowDescription names it.
                            te.source_table = re.view ? re.view->id : re.rel->id;
                            te.source_column = static_cast<int16_t>(i + 1);
                        }
                        q->targets.push_back(std::move(te));
                    }
                    any = true;
                }
                if (!any && !rel.empty())
                    return missing_rte(sc, rel, t.loc);
                if (!any && s.from.empty())
                    return fail("42601", "SELECT * with no tables specified is not valid", t.loc);
                continue;
            }
            // (x).*: one column per field of x, each bound from x anew.
            if (t.value->kind == ast::expr_kind::field && static_cast<const ast::field_expr&>(*t.value).field == "*")
            {
                const ast::expr& arg = *static_cast<const ast::field_expr&>(*t.value).arg;
                bound::expr_ptr whole;
                if (!expr(arg, sc, place::target, whole))
                    return false;
                std::vector<std::pair<std::string, type_ref>> fields;
                if (!fields_of(*whole, sc, fields))
                {
                    if (whole->type.oid == types::record)
                        return fail("42809", "record type has not been registered", t.value->loc);
                    return fail("42809", "type " + format_type(whole->type.oid, -1) + " is not composite", t.value->loc);
                }
                // Bound once more for each field below; this one only named them.
                forget_bound(*q, *whole);
                for (const auto& [fname, ftype] : fields)
                {
                    target_entry te;
                    bound::expr_ptr b;
                    if (!expr(arg, sc, place::target, b) || !select_field(std::move(b), fname, sc, t.value->loc, te.e))
                        return false;
                    te.name = fname;
                    q->targets.push_back(std::move(te));
                }
                continue;
            }
            target_entry te;
            if (!expr(*t.value, sc, place::target, te.e))
                return false;
            // An unknown literal in the output is text, as Postgres resolves it there, but not yet in a UNION's side.
            // An INSERT's source keeps a bare literal unknown for the column, as transformInsertStmt.
            if (!set_leaf && !(insert_leaf && t.value->kind == ast::expr_kind::constant) &&
                te.e->type.oid == types::unknown &&
                !coerce(te.e, {types::text, -1}, cast_context::implicit, t.loc))
                return false;
            te.name = t.alias.empty() ? column_name(*t.value) : t.alias;
            if (te.e->k == bound::kind::column)
            {
                // Only a column of this level names its table: an outer one's range entry is the outer query's.
                const auto& col = static_cast<const bound::column&>(*te.e);
                const range_entry* re =
                    col.levels_up == 0 && col.rte < q->rtable.size() ? &q->rtable[col.rte] : nullptr;
                if (re && (re->t == range_entry::type::relation || (re->t == range_entry::type::subquery && re->view)))
                {
                    te.source_table = re->view ? re->view->id : re->rel->id;
                    te.source_column = static_cast<int16_t>(col.attno);
                }
            }
            q->targets.push_back(std::move(te));
        }
        if (s.where && (!expr(*s.where, sc, place::where, q->from.where) || !boolean(q->from.where, "WHERE", s.where->loc)))
            return false;
        // GROUP BY: an output name or ordinal, else an expression; ROLLUP, CUBE and GROUPING SETS as sets, the
        // items' sets multiplied as Postgres' expand_grouping_sets does.
        std::vector<std::vector<uint16_t>> sets(1);
        bool any_sets = false;
        for (const ast::grouping& g : s.group_by)
        {
            std::vector<std::vector<uint16_t>> mine;
            if (!grouping_sets_of(g, *q, sc, mine))
                return false;
            any_sets = any_sets || g.t != ast::grouping::type::expr;
            if (sets.size() * mine.size() > 4096)
                return fail("54001", "too many grouping sets present (maximum 4096)", s.loc);
            std::vector<std::vector<uint16_t>> product;
            for (const auto& a : sets)
                for (const auto& b : mine)
                {
                    product.push_back(a);
                    product.back().insert(product.back().end(), b.begin(), b.end());
                }
            sets = std::move(product);
        }
        for (const auto& set : sets)
            for (const uint16_t at : set)
                if (std::find(q->group_by.begin(), q->group_by.end(), at) == q->group_by.end())
                    q->group_by.push_back(at);
        for (const uint16_t at : q->group_by)
            if (is_geometric(q->targets[at].e->type.oid) && !equality(q->targets[at].e->type.oid, q->targets[at].e->loc))
                return false;
        if (any_sets)
        {
            for (auto& set : sets)
            {
                std::sort(set.begin(), set.end());
                set.erase(std::unique(set.begin(), set.end()), set.end());
            }
            // GROUP BY DISTINCT drops a set that came before, as Postgres does after its expansion.
            if (s.group_distinct)
            {
                std::vector<std::vector<uint16_t>> once;
                for (auto& set : sets)
                    if (std::find(once.begin(), once.end(), set) == once.end())
                        once.push_back(std::move(set));
                sets = std::move(once);
            }
            q->grouping_sets = std::move(sets);
            q->has_aggregates = true;
        }
        if (s.having && (!expr(*s.having, sc, place::having, q->having) || !boolean(q->having, "HAVING", s.having->loc)))
            return false;
    }
    // ORDER BY: an output name or ordinal, else an expression (added as a junk target).
    for (const ast::sort_by& o : s.order_by)
    {
        uint16_t at = 0;
        if (!group_or_order_item(*o.e, *q, sc, place::order_by, at))
            return false;
        order_key k;
        k.target = at;
        k.desc = o.d == ast::sort_by::dir::desc;
        k.nulls_first = o.n == ast::sort_by::nulls::none ? k.desc : o.n == ast::sort_by::nulls::first;
        k.cmp = ordering(q->targets[at].e->type.oid, o.d == ast::sort_by::dir::using_ ? o.using_op : std::string_view(),
                         o.e->loc);
        if (!k.cmp)
            return false;
        if (q->set_op && q->targets[at].junk)
            return fail("0A000", "ORDER BY on a UNION/INTERSECT/EXCEPT result must be on one of the result columns",
                        o.e->loc);
        q->order_by.push_back(k);
    }
    // DISTINCT and DISTINCT ON.
    if (s.dist == ast::select_stmt::distinct::distinct)
    {
        q->distinct = true;
        for (auto& t : q->targets)
        {
            if (t.e->type.oid == types::unknown && !coerce(t.e, literal_text(), cast_context::implicit, s.loc))
                return false;
            if (!t.junk && is_geometric(t.e->type.oid) && !equality(t.e->type.oid, t.e->loc))
                return false;
        }
        for (const order_key& k : q->order_by)
            if (q->targets[k.target].junk)
            {
                const bool strict = m_cx.mysql_full_group_by;
                if (!m_cx.mysql || strict)
                    return fail("42P10", "for SELECT DISTINCT, ORDER BY expressions must appear in select list",
                                s.order_by[&k - q->order_by.data()].e->loc);
                q->distinct_resort = true;
            }
        if (q->distinct_resort)
            for (uint16_t i = 0; i < q->targets.size(); ++i)
                if (!q->targets[i].junk)
                {
                    order_key k;
                    k.target = i;
                    k.cmp = ordering(q->targets[i].e->type.oid, {}, s.loc);
                    if (!k.cmp)
                        return false;
                    q->distinct_on.push_back(k);
                }
    }
    else if (s.dist == ast::select_stmt::distinct::on)
    {
        // As transformDistinctOnClause: the expressions lead the ORDER BY, those it lacks follow in their own order, and
        // distinct_on holds them in that order with the ORDER BY's direction.
        q->distinct = true;
        std::vector<std::pair<uint16_t, ast::loc_t>> on;
        for (const auto& e : s.distinct_on)
        {
            uint16_t at = 0;
            if (!group_or_order_item(*e, *q, sc, place::order_by, at))
                return false;
            on.emplace_back(at, e->loc);
        }
        const auto loc_of = [&](uint16_t t) {
            return std::find_if(on.begin(), on.end(), [&](const auto& o) { return o.first == t; })->second;
        };
        const auto listed = [&](uint16_t t) {
            return std::any_of(q->distinct_on.begin(), q->distinct_on.end(), [&](const order_key& k) { return k.target == t; });
        };
        const auto mismatch = [&](ast::loc_t at) {
            return fail("42P10", "SELECT DISTINCT ON expressions must match initial ORDER BY expressions", at);
        };
        bool skipped = false;
        for (const order_key& k : q->order_by)
        {
            if (std::none_of(on.begin(), on.end(), [&](const auto& o) { return o.first == k.target; }))
                skipped = true;
            else if (skipped)
                return mismatch(loc_of(k.target));
            else if (!listed(k.target))
                q->distinct_on.push_back(k);
        }
        for (const auto& [at, loc] : on)
        {
            if (listed(at))
                continue;
            if (skipped)
                return mismatch(loc);
            order_key k;
            k.target = at;
            k.cmp = ordering(q->targets[at].e->type.oid, {}, loc);
            if (!k.cmp)
                return false;
            q->distinct_on.push_back(k);
        }
    }
    // LIMIT and OFFSET as int8, no column of the query allowed.
    if (s.limit)
    {
        scope none;
        none.q = q.get();
        none.outer = outer;
        if (!expr(*s.limit, none, place::limit, q->limit) ||
            !coerce(q->limit, {types::int8, -1}, cast_context::assignment, s.limit->loc))
            return false;
        q->with_ties = s.fetch_with_ties;
    }
    if (s.offset)
    {
        scope none;
        none.q = q.get();
        none.outer = outer;
        if (!expr(*s.offset, none, place::limit, q->offset) ||
            !coerce(q->offset, {types::int8, -1}, cast_context::assignment, s.offset->loc))
            return false;
    }
    // FOR UPDATE / SHARE.
    for (const ast::locking& l : s.locks)
    {
        if (q->has_aggregates || !q->group_by.empty() || q->distinct || q->set_op)
            return fail("0A000", "FOR UPDATE is not allowed with aggregates, GROUP BY, DISTINCT or set operations", s.loc);
        for (uint16_t i = 0; i < q->rtable.size(); ++i)
        {
            const range_entry& re = q->rtable[i];
            if (re.t != range_entry::type::relation)
                continue;
            bool named = l.of.empty();
            for (const ast::qname& n : l.of)
                named |= n.last() == re.alias;
            if (named && re.rel && re.rel->k == relation_desc::kind::materialized_view)
                return fail("42809", "cannot lock rows in materialized view \"" + re.rel->name + "\"", s.loc);
            if (named)
            {
                q->locks.push_back({i, l.s, l.w});
                q->rtable[i].required_rights |= acl_update;
                if (!from_security(*q, i, true))
                    return false;
            }
        }
    }
    // Windows: each OVER of this level becomes a clause (a named one refined by its reference).
    for (const ast::window_def* w : m_pending_windows)
    {
        const ast::window_def* base = w;
        if (!w->ref.empty())
        {
            base = nullptr;
            for (const ast::window_def& d : s.windows)
                if (d.name == w->ref)
                    base = &d;
            if (!base)
                return fail("42704", "window \"" + w->ref + "\" does not exist", s.loc);
        }
        window_clause wc;
        for (const auto& pe : (w->partition.empty() ? base->partition : w->partition))
        {
            uint16_t at = 0;
            if (!group_or_order_item(*pe, *q, sc, place::order_by, at, true))
                return false;
            wc.partition.push_back(at);
        }
        for (const ast::sort_by& o : (w->order.empty() ? base->order : w->order))
        {
            uint16_t at = 0;
            if (!group_or_order_item(*o.e, *q, sc, place::order_by, at, true))
                return false;
            order_key k;
            k.target = at;
            k.desc = o.d == ast::sort_by::dir::desc;
            k.nulls_first = o.n == ast::sort_by::nulls::none ? k.desc : o.n == ast::sort_by::nulls::first;
            k.cmp = ordering(q->targets[at].e->type.oid, {}, o.e->loc);
            if (!k.cmp)
                return false;
            wc.order.push_back(k);
        }
        const ast::window_def& fr = w->mode != ast::window_def::frame::none ? *w : *base;
        wc.mode = fr.mode;
        wc.start = fr.mode == ast::window_def::frame::none ? ast::frame_bound::type::unbounded_preceding : fr.start.t;
        wc.end = fr.mode == ast::window_def::frame::none ? ast::frame_bound::type::current_row
                 : fr.has_end ? fr.end.t : ast::frame_bound::type::current_row;
        wc.excl = fr.excl;
        for (auto [src, dst] : {std::pair{&fr.start, &wc.start_offset}, std::pair{&fr.end, &wc.end_offset}})
            if (src->offset)
            {
                scope none;
                none.q = q.get();
                none.outer = outer;
                if (!expr(*src->offset, none, place::limit, *dst))
                    return false;
            }
        q->windows.push_back(std::move(wc));
    }
    // A recursive term reads its own rows a round at a time, which no aggregate over them can.
    if (!q->aggregates.empty())
        for (const range_entry& r : q->rtable)
            if (r.worktable)
                return fail("42P19", "aggregate functions are not allowed in a recursive query's recursive term",
                            q->aggregates[0]->loc);
    // A query with aggregates or GROUP BY: every column outside an aggregate is grouped, or its table's primary key
    // is (Postgres' functional dependency).
    if (q->has_aggregates || !q->group_by.empty() || q->having || !q->grouping_sets.empty())
    {
        std::set<std::pair<uint16_t, uint16_t>> grouped_cols, dependent;
        std::set<uint16_t> grouped_by_pk;
        // A key decides other columns only where every grouping set holds it.
        const auto in_every_set = [&](uint16_t g) {
            return std::all_of(q->grouping_sets.begin(), q->grouping_sets.end(), [&](const std::vector<uint16_t>& set) {
                return std::find(set.begin(), set.end(), g) != set.end();
            });
        };
        std::set<std::pair<uint16_t, uint16_t>> common_cols;
        for (const uint16_t g : q->group_by)
            if (q->targets[g].e->k == bound::kind::column && in_every_set(g))
            {
                const auto& c = static_cast<const bound::column&>(*q->targets[g].e);
                if (c.levels_up == 0)
                    common_cols.insert({c.rte, c.attno});
            }
        for (const uint16_t g : q->group_by)
            if (q->targets[g].e->k == bound::kind::column)
            {
                const auto& c = static_cast<const bound::column&>(*q->targets[g].e);
                if (c.levels_up == 0)
                    grouped_cols.insert({c.rte, c.attno});
            }
        for (uint16_t i = 0; i < q->rtable.size(); ++i)
            if (const range_entry& re = q->rtable[i]; re.t == range_entry::type::relation && re.rel)
                if (const index_desc* pk = re.rel->primary())
                {
                    bool all = true;
                    for (const int16_t a : pk->columns)
                        all &= a > 0 && common_cols.count({i, static_cast<uint16_t>(a)}) > 0;
                    if (all)
                        grouped_by_pk.insert(i);
                }
        const auto check = [&](bound::expr& e, ast::loc_t loc, int expr_no = 0) {
            bool ok = true;
            std::string bad, my_bad;
            ast::loc_t grouping_arg = 0;
            // A grouped expression stands for itself; below it nothing more is looked at.
            std::function<void(const bound::expr&)> visit = [&](const bound::expr& x) {
                if (!ok)
                    return;
                for (const uint16_t g : q->group_by)
                    if (same(x, *q->targets[g].e))
                        return;
                if (x.k == bound::kind::aggregate || x.k == bound::kind::window || x.k == bound::kind::sublink)
                    return;
                if (x.k == bound::kind::grouping)
                {
                    // One of an outer level is checked there.
                    if (static_cast<const bound::list&>(x).levels_up)
                        return;
                    for (const auto& a : static_cast<const bound::list&>(x).args)
                        if (std::none_of(q->group_by.begin(), q->group_by.end(),
                                         [&](uint16_t g) { return same(*a, *q->targets[g].e); }))
                        {
                            ok = false;
                            grouping_arg = a->loc;
                        }
                    return;
                }
                if (x.k == bound::kind::column)
                {
                    const auto& c = static_cast<const bound::column&>(x);
                    if (c.levels_up == 0 && !grouped_cols.count({c.rte, c.attno}) && !grouped_by_pk.count(c.rte))
                    {
                        ok = false;
                        const range_entry& re = q->rtable[c.rte];
                        const std::string col = !c.attno                     ? std::string("ctid")
                                                : c.attno == re.tableoid_attno ? std::string("tableoid")
                                                                               : re.names[c.attno - 1];
                        bad = re.alias + "." + col;
                        // MySQL names it database.table.column.
                        const schema_desc* sd = re.rel && m_cx.catalog ? m_cx.catalog->schema(re.rel->schema) : nullptr;
                        my_bad = (sd ? sd->name + "." : std::string()) + (re.rel ? re.rel->name : re.alias) + "." + col;
                    }
                    else if (c.levels_up == 0 && !grouped_cols.count({c.rte, c.attno}))
                        dependent.insert({c.rte, c.attno});
                    return;
                }
                // The direct children only: one that is grouped as a whole is not looked into.
                detail::each_child(x, visit);
            };
            visit(e);
            if (!ok && bad.empty())
                fail("42803", "arguments to GROUPING must be grouping expressions of the associated query level",
                     grouping_arg);
            else if (!ok && m_cx.mysql && expr_no > 0)
                fail("42803", q->group_by.empty()
                                  ? "In aggregated query without GROUP BY, expression #" + std::to_string(expr_no) +
                                        " of SELECT list contains nonaggregated column '" + my_bad +
                                        "'; this is incompatible with sql_mode=only_full_group_by"
                                  : "Expression #" + std::to_string(expr_no) +
                                        " of SELECT list is not in GROUP BY clause and contains nonaggregated column '" +
                                        my_bad + "' which is not functionally dependent on columns in GROUP BY clause; "
                                        "this is incompatible with sql_mode=only_full_group_by",
                     loc);
            else if (!ok)
                fail("42803", "column \"" + bad + "\" must appear in the GROUP BY clause or be used in an aggregate function",
                     loc);
            return ok;
        };
        int expr_no = 0;
        for (target_entry& t : q->targets)
            if (!check(*t.e, t.e->loc, t.junk ? 0 : ++expr_no))
                return false;
        if (q->having && !check(*q->having, q->having->loc))
            return false;
        for (const auto& [id, twin] : q->outer_owned)
            if (!check(*twin, twin->loc))
                return false;
        // A column its table's grouped key decides is grouped too, which keeps the groups and carries it to the output;
        // the key is in every grouping set, so the column joins each.
        for (const auto& [rte, attno] : dependent)
        {
            if (!attno || attno > q->rtable[rte].types.size())
                continue;
            auto c = std::make_unique<bound::column>();
            c->rte = rte;
            c->attno = attno;
            c->type = q->rtable[rte].types[attno - 1];
            const uint16_t at = target_of(*q, std::move(c), q->rtable[rte].names[attno - 1]);
            if (std::find(q->group_by.begin(), q->group_by.end(), at) == q->group_by.end())
                q->group_by.push_back(at);
            for (auto& set : q->grouping_sets)
                if (std::find(set.begin(), set.end(), at) == set.end())
                    set.push_back(at);
        }
    }
    if (m_err.sqlstate.empty() && !outer)
        q->param_types = m_params;
    out = std::move(q);
    return m_err.sqlstate.empty();
}

// GROUP BY's and ORDER BY's item: an output column by its number or its name (ORDER BY's bare name, GROUP BY's when
// no input column has it), else an expression over the input; a window's items take SQL99's rules, expressions only.
bool binder::group_or_order_item(const ast::expr& e, query& q, scope& sc, place p, uint16_t& out, bool sql99)
{
    // A grouped or sorted output's unknown literal (kept for a UNION or an INSERT) is text from here on.
    const auto at_target = [&](size_t i) {
        out = static_cast<uint16_t>(i);
        return q.targets[i].e->type.oid != types::unknown ||
               coerce(q.targets[i].e, {types::text, -1}, cast_context::implicit, e.loc);
    };
    if (!sql99 && e.kind == ast::expr_kind::constant &&
        static_cast<const ast::constant&>(e).t == ast::constant::type::integer)
    {
        const long n = std::stol(static_cast<const ast::constant&>(e).value);
        size_t seen = 0;
        for (size_t i = 0; i < q.targets.size(); ++i)
            if (!q.targets[i].junk && ++seen == static_cast<size_t>(n))
                return at_target(i);
        return fail("42P10", std::string(p == place::group_by ? "GROUP BY" : "ORDER BY") + " position " +
                                 std::to_string(n) + " is not in select list", e.loc);
    }
    if (!sql99 && e.kind == ast::expr_kind::column)
    {
        const auto& c = static_cast<const ast::column_ref&>(e);
        if (c.fields.size() == 1)
        {
            int match = -1;
            for (size_t i = 0; i < q.targets.size(); ++i)
                if (!q.targets[i].junk && (q.targets[i].name == c.fields[0] || (m_cx.mysql && fold_equal(q.targets[i].name, c.fields[0]))))
                {
                    if (match >= 0 && !same(*q.targets[static_cast<size_t>(match)].e, *q.targets[i].e))
                    {
                        if (p == place::order_by)
                            return fail("42702", "ORDER BY \"" + c.fields[0] + "\" is ambiguous", e.loc);
                    }
                    else if (match < 0)
                        match = static_cast<int>(i);
                }
            // ORDER BY prefers the output name; GROUP BY an input column of the name first.
            if (match >= 0 && p == place::order_by)
                return at_target(static_cast<size_t>(match));
            if (match >= 0 && p == place::group_by)
            {
                bound::expr_ptr probe;
                bind_error saved = m_err;
                if (!column_ref(c, sc, p, probe))
                {
                    m_err = saved;
                    return at_target(static_cast<size_t>(match));
                }
                return out = target_of(q, std::move(probe), c.fields[0]), true;
            }
        }
    }
    bound::expr_ptr b;
    if (!expr(e, sc, p == place::group_by ? place::group_by : place::order_by, b))
        return false;
    if (b->type.oid == types::unknown && !coerce(b, literal_text(), cast_context::implicit, e.loc))
        return false;
    out = target_of(q, std::move(b), column_name(e));
    return true;
}

bool binder::grouping_sets_of(const ast::grouping& g, query& q, scope& sc, std::vector<std::vector<uint16_t>>& out)
{
    using gt = ast::grouping::type;
    // An item's columns: (a, b) written without ROW stands for its parts, as Postgres flattens it.
    const auto leaves = [&](const auto& self, const ast::expr& e, std::vector<uint16_t>& set) -> bool {
        if (e.kind == ast::expr_kind::row && !static_cast<const ast::list_expr&>(e).explicit_row)
        {
            for (const auto& x : static_cast<const ast::list_expr&>(e).items)
                if (!self(self, *x, set))
                    return false;
            return true;
        }
        uint16_t at = 0;
        if (!group_or_order_item(e, q, sc, place::group_by, at))
            return false;
        set.push_back(at);
        return true;
    };
    out.clear();
    switch (g.t)
    {
    case gt::expr:
        out.emplace_back();
        return leaves(leaves, *g.e, out.back());
    case gt::empty:
        out.emplace_back();
        return true;
    case gt::rollup:
    case gt::cube:
    {
        std::vector<std::vector<uint16_t>> parts(g.items.size());
        for (size_t i = 0; i < g.items.size(); ++i)
            if (!leaves(leaves, *g.items[i].e, parts[i]))
                return false;
        const size_t n = parts.size();
        if (g.t == gt::cube && n > 12)
            return fail("54001", "too many grouping sets present (maximum 4096)", 0);
        if (g.t == gt::rollup)
            for (size_t k = n + 1; k-- > 0;)
            {
                out.emplace_back();
                for (size_t i = 0; i < k; ++i)
                    out.back().insert(out.back().end(), parts[i].begin(), parts[i].end());
            }
        else
            // CUBE(a, b, c) runs from (a, b, c) down to (), the first item the highest bit, as Postgres lists them.
            for (size_t m = (size_t{1} << n); m-- > 0;)
            {
                out.emplace_back();
                for (size_t i = 0; i < n; ++i)
                    if (m & (size_t{1} << (n - 1 - i)))
                        out.back().insert(out.back().end(), parts[i].begin(), parts[i].end());
            }
        return true;
    }
    case gt::sets:
        for (const ast::grouping& x : g.items)
        {
            std::vector<std::vector<uint16_t>> mine;
            if (!grouping_sets_of(x, q, sc, mine))
                return false;
            if (out.size() + mine.size() > 4096)
                return fail("54001", "too many grouping sets present (maximum 4096)", 0);
            for (auto& m : mine)
                out.push_back(std::move(m));
        }
        return true;
    }
    return true;
}

// ── INSERT, UPDATE, DELETE ──────────────────────────────────────────────────

namespace
{

const relation_desc* target_relation(binder& b, const ast::qname& n, std::shared_ptr<const relation_desc>& keep,
                                     bool views = false)
{
    const relation_desc* r = nullptr;
    // The system catalogs are made from the descriptors and not changed by statements.
    const bool catalog_schema = n.parts.size() == 2 && (n.parts[0] == "pg_catalog" || n.parts[0] == "information_schema");
    if ((n.parts.size() == 1 || catalog_schema) &&
        system_relation(n.parts.size() == 2 && n.parts[0] == "information_schema" ? information_schema_namespace
                                                                                 : pg_catalog_namespace,
                        n.last()))
    {
        b.fail("42809", "cannot change system catalog \"" + n.last() + "\"", n.loc);
        return nullptr;
    }
    if (n.parts.size() == 1)
        r = b.cx().catalog->resolve(n.last(), b.cx().search_path);
    else if (n.parts.size() == 2)
    {
        if (other_temp_schema(b.cx(), n.parts[0]))
        {
            b.fail("0A000", "cannot access temporary tables of other sessions", n.loc);
            return nullptr;
        }
        if (const schema_desc* s = find_schema(b.cx(), n.parts[0]))
            r = b.cx().catalog->relation(s->id, n.last());
    }
    if (!r)
    {
        b.fail("42P01", "relation \"" + n.last() + "\" does not exist", n.loc);
        return nullptr;
    }
    if (r->k != relation_desc::kind::table && r->k != relation_desc::kind::partitioned &&
        !(views && r->k == relation_desc::kind::view) &&
        !(b.cx().fill_view && r->k == relation_desc::kind::materialized_view))
    {
        b.fail("42809", "cannot change " + std::string(r->k == relation_desc::kind::materialized_view ? "materialized view" : "relation") + " \"" + r->name + "\"", n.loc);
        return nullptr;
    }
    for (const auto& sp : b.cx().catalog->relations())
        if (sp.get() == r)
            keep = sp;
    return r;
}

// The value a[i] = x or a[i:j] = b gave, which a later assignment to the same column applies to.
bool is_array_assignment(const bound::expr& e)
{
    if (e.k != bound::kind::call)
        return false;
    const std::string_view f = static_cast<const bound::call&>(e).func->name;
    return f == "array_assign" || f == "array_assign_slice" || f == "jsonb_subscript_assign";
}

// The table and column a RETURNING column names: through a view the view's, as Postgres reports its Var.
void returning_source(const range_entry& re, uint16_t attno, target_entry& te)
{
    if (!re.through_view)
    {
        te.source_table = re.rel->id;
        te.source_column = static_cast<int16_t>(attno);
        return;
    }
    for (size_t k = 0; k < re.view_exprs.size(); ++k)
        if (const bound::expr* v = re.view_exprs[k].get(); v && v->k == bound::kind::column &&
                                                           static_cast<const bound::column*>(v)->attno == attno)
        {
            te.source_table = re.through_view->id;
            te.source_column = static_cast<int16_t>(k + 1);
            return;
        }
}

}   // namespace

bool binder::returning(const ast::returning_list& rl, query& q, scope& sc)
{
    for (const ast::target& t : rl.targets)
    {
        const auto* c = t.value->kind == ast::expr_kind::column ? static_cast<const ast::column_ref*>(t.value.get())
                                                                 : nullptr;
        if ((c && !c->fields.empty() && c->fields.back() == "*") || t.value->kind == ast::expr_kind::star)
        {
            const range_entry& re = q.rtable[q.result_rte];
            const std::vector<std::string>& names = visible_names(re);
            for (size_t i = 0; i < names.size(); ++i)
                if (!names[i].empty())
                {
                    target_entry te;
                    te.e = visible_column(q, q.result_rte, static_cast<uint16_t>(i + 1), 0, t.loc);
                    if (!te.e)
                        return fail("0A000", "a view column holding a sub-select cannot be returned here", t.loc);
                    te.name = names[i];
                    te.source_table = re.through_view ? re.through_view->id : re.rel->id;
                    te.source_column = static_cast<int16_t>(i + 1);
                    q.returning.push_back(std::move(te));
                }
            continue;
        }
        target_entry te;
        if (!expr(*t.value, sc, place::returning, te.e))
            return false;
        if (te.e->type.oid == types::unknown && !coerce(te.e, {types::text, -1}, cast_context::implicit, t.loc))
            return false;
        te.name = t.alias.empty() ? column_name(*t.value) : t.alias;
        // A column of the target alone says where it comes from, as Postgres' RowDescription does.
        if (te.e->k == bound::kind::column)
            if (const auto& c = static_cast<const bound::column&>(*te.e); c.rte == q.result_rte && c.levels_up == 0)
                returning_source(q.rtable[q.result_rte], c.attno, te);
        q.returning.push_back(std::move(te));
    }
    return true;
}

bool binder::dml_target(const ast::qname& n, char verb, query& q, bound::expr_ptr& qual)
{
    std::shared_ptr<const relation_desc> rel;
    const relation_desc* r = target_relation(*this, n, rel, true);
    if (!r)
        return false;
    if (r->k == relation_desc::kind::table || r->k == relation_desc::kind::materialized_view ||
        r->k == relation_desc::kind::partitioned)
    {
        range_entry target;
        target.t = range_entry::type::relation;
        target.rel = rel;
        relation_columns(*r, target);
        q.rtable.push_back(std::move(target));
        // UPDATE and DELETE read a partitioned table's rows from its leaves, each a range entry of its own.
        if (r->k == relation_desc::kind::partitioned && verb != 'i')
        {
            const uint16_t out = static_cast<uint16_t>(q.rtable.size() - 1);
            auto router = partition_router::build(*cx().catalog, *r, cx().time_zone);
            for (const partition_router::leaf& l : router->leaves())
            {
                range_entry c;
                c.t = range_entry::type::relation;
                c.rel = l.rel;
                c.alias = l.rel->name;
                c.in_from = false;
                c.inh_parent = out;
                relation_columns(*l.rel, c);
                q.rtable.push_back(std::move(c));
                q.rtable[out].inh_children.push_back(static_cast<uint16_t>(q.rtable.size() - 1));
                q.rtable[out].inh_maps.push_back(l.from_parent);
            }
            q.rtable[out].router = std::move(router);
        }
        return true;
    }
    if (view_target(rel, q, qual, 0))
        return true;
    if (m_err.sqlstate == "55000" && m_err.message.empty())
    {
        // The view is not automatically updatable: the DETAIL says why, as Postgres' rewriter words it.
        const std::string what = verb == 'i' ? "insert into" : verb == 'u' ? "update" : "delete from";
        const std::string doing = verb == 'i' ? "inserting into" : verb == 'u' ? "updating" : "deleting from";
        const std::string op = verb == 'i' ? "INSERT" : verb == 'u' ? "UPDATE" : "DELETE";
        m_err.message = "cannot " + what + " view \"" + r->name + "\"";
        m_err.hint = "To enable " + doing + " the view, provide an INSTEAD OF " + op + " trigger or an unconditional ON " +
                     op + " DO INSTEAD rule.";
        m_err.position = 0;
    }
    return false;
}

bool binder::view_target(const std::shared_ptr<const relation_desc>& v, query& q, bound::expr_ptr& qual, int depth,
                         bool cascaded)
{
    const auto no = [&](const char* why) {
        m_err = bind_error{"55000", "", why, "", 0};
        return false;
    };
    auto stmts = std::make_shared<std::vector<ast::statement_ptr>>();
    ast::parse_error pe;
    if (depth > 64 || !ast::parse(v->view_sql, *stmts, pe) || stmts->size() != 1 ||
        (*stmts)[0]->kind != ast::stmt_kind::select)
        return fail("XX000", "the query of view \"" + v->name + "\" does not read: " + pe.message, 0);
    const ast::select_stmt& s = *static_cast<const ast::select_statement&>(*(*stmts)[0]).select;
    using T = ast::select_stmt::type;
    if (s.t == T::set_op)
        return no("Views containing UNION, INTERSECT, or EXCEPT are not automatically updatable.");
    if (s.with)
        return no("Views containing WITH are not automatically updatable.");
    if (s.t == T::simple && s.dist != ast::select_stmt::distinct::none)
        return no("Views containing DISTINCT are not automatically updatable.");
    if (!s.group_by.empty())
        return no("Views containing GROUP BY are not automatically updatable.");
    if (s.having)
        return no("Views containing HAVING are not automatically updatable.");
    if (s.limit || s.offset)
        return no("Views containing LIMIT or OFFSET are not automatically updatable.");
    if (s.t != T::simple || s.from.size() != 1 || s.from[0]->kind != ast::from_kind::table)
        return no("Views that do not select from a single table or view are not automatically updatable.");
    const auto& from = static_cast<const ast::table_ref&>(*s.from[0]);
    if (!from.sample_method.parts.empty())
        return no("Views containing TABLESAMPLE are not automatically updatable.");
    std::shared_ptr<const relation_desc> base;
    {
        ++view_depth;
        const relation_desc* b = target_relation(*this, from.name, base, true);
        --view_depth;
        if (!b)
        {
            if (m_err.sqlstate != "42809")
                return false;
            return no("Views that do not select from a single table or view are not automatically updatable.");
        }
    }
    if (base->k == relation_desc::kind::view)
    {
        if (!view_target(base, q, qual, depth + 1, cascaded || v->check_option == relation_desc::check::cascaded))
            return false;
    }
    else
    {
        range_entry target;
        target.t = range_entry::type::relation;
        target.rel = base;
        relation_columns(*base, target);
        q.rtable.push_back(std::move(target));
    }
    range_entry& e = q.rtable[0];
    e.alias = from.alias.present() ? from.alias.name : base->name;
    const bool straight = !e.through_view;
    if (from.alias.present())
    {
        std::vector<std::string>& names = e.through_view ? e.view_names : e.names;
        for (size_t i = 0, j = 0; i < from.alias.columns.size() && j < names.size(); ++j)
            if (!names[j].empty())
                names[j] = from.alias.columns[i++];
    }
    // The view's columns and WHERE over the table's row, read with the view's owner's names.
    scope inner;
    inner.q = &q;
    inner.names.push_back({0, true, true});
    std::vector<bound::expr_ptr> cols;
    std::vector<const ast::expr*> sources;
    bound::expr_ptr where;
    ++view_depth;
    bool ok = true;
    for (const ast::target& t : s.targets)
    {
        const auto* c = t.value->kind == ast::expr_kind::column ? static_cast<const ast::column_ref*>(t.value.get())
                                                                 : nullptr;
        if ((c && !c->fields.empty() && c->fields.back() == "*") || t.value->kind == ast::expr_kind::star)
        {
            const std::vector<std::string>& names = visible_names(e);
            for (size_t i = 0; ok && i < names.size(); ++i)
                if (!names[i].empty())
                {
                    ok = (cols.emplace_back(visible_column(q, 0, static_cast<uint16_t>(i + 1), 0, t.loc))) != nullptr;
                    sources.push_back(nullptr);
                }
            continue;
        }
        bound::expr_ptr x;
        ok = ok && expr(*t.value, inner, place::target, x);
        if (ok && x->type.oid == types::unknown)
            ok = coerce(x, {types::text, -1}, cast_context::implicit, t.loc);
        if (ok)
        {
            cols.push_back(std::move(x));
            sources.push_back(straight ? t.value.get() : nullptr);
        }
    }
    if (ok && s.where)
        ok = expr(*s.where, inner, place::where, where) && boolean(where, "WHERE", s.where->loc);
    --view_depth;
    if (!ok)
        return false;
    for (const bound::expr_ptr& x : cols)
    {
        const char* why = nullptr;
        walk(*x, [&](bound::expr& n) {
            if (n.k == bound::kind::aggregate)
                why = "Views that return aggregate functions are not automatically updatable.";
            else if (n.k == bound::kind::window)
                why = "Views that return window functions are not automatically updatable.";
            else if (n.k == bound::kind::call && static_cast<bound::call&>(n).func &&
                     static_cast<bound::call&>(n).func->set_returning)
                why = "Views that return set-returning functions are not automatically updatable.";
        });
        if (why)
            return no(why);
    }
    std::vector<std::string> names;
    for (const column_desc& c : v->columns)
        if (!c.dropped)
            names.push_back(c.name);
    if (names.size() != cols.size())
        return fail("XX000", "the query of view \"" + v->name + "\" does not give its columns", 0);
    // Its own condition is the new row's to meet when it has a check option or one above it is CASCADED.
    if (where && (cascaded || v->check_option != relation_desc::check::none))
        q.view_checks.emplace_back(v->name, clone_shifted(*where, 0));
    if (where)
    {
        if (qual)
        {
            auto a = make<bound::list>(bound::kind::and_);
            a->type = {types::bool_, -1};
            a->args.push_back(std::move(qual));
            a->args.push_back(std::move(where));
            qual = std::move(a);
        }
        else
            qual = std::move(where);
    }
    if (!e.owner_view)
        e.owner_view = v;
    if (straight)
        e.view_from_alias = e.alias;
    e.through_view = v;
    e.view_names = std::move(names);
    e.view_exprs = std::move(cols);
    e.view_sources = std::move(sources);
    e.view_query = straight ? std::shared_ptr<const std::vector<ast::statement_ptr>>(std::move(stmts)) : nullptr;
    return true;
}

const column_desc* binder::view_column(const range_entry& e, const std::string& name, char verb, ast::loc_t loc)
{
    for (size_t i = 0; i < e.view_names.size(); ++i)
        if (e.view_names[i] == name)
        {
            const bound::expr& x = *e.view_exprs[i];
            if (x.k == bound::kind::column && static_cast<const bound::column&>(x).levels_up == 0 &&
                static_cast<const bound::column&>(x).rte == 0)
                return &e.rel->columns[static_cast<const bound::column&>(x).attno - 1];
            fail_detail("0A000", std::string(verb == 'i' ? "cannot insert into" : "cannot update") + " column \"" +
                                     name + "\" of view \"" + e.through_view->name + "\"",
                        0, "View columns that are not columns of their base relation are not updatable.");
            return nullptr;
        }
    fail("42703", "column \"" + name + "\" of relation \"" + e.through_view->name + "\" does not exist", loc);
    return nullptr;
}

bool binder::insert(const ast::insert_statement& s, std::unique_ptr<query>& out, const scope* cte_up)
{
    m_my_writes = m_cx.mysql;
    auto q = std::make_unique<query>();
    q->cmd = query::command::insert;
    scope sc;
    sc.q = q.get();
    sc.cte_up = cte_up;
    if (s.with && !with_clause(*s.with, sc, *q, !cte_up))
        return false;
    std::shared_ptr<const relation_desc> rel;
    bound::expr_ptr view_qual;
    if (!dml_target(s.table, 'i', *q, view_qual))
        return false;
    const relation_desc* r = q->rtable[0].rel.get();
    const std::shared_ptr<const relation_desc> view = q->rtable[0].through_view;
    q->rtable[0].alias = s.alias.empty() ? (view ? view->name : r->name) : s.alias;
    q->rtable[0].in_from = false;
    q->rtable[0].required_rights = acl_insert;
    q->result_rte = 0;
    if (view && s.conflict)
        return fail("0A000", "ON CONFLICT is not supported on a view", s.loc);
    // A view's column that is no column of the table, reached by the values: refused as Postgres does.
    constexpr uint16_t not_a_column = UINT16_MAX;
    std::vector<std::string> implicit;
    const auto view_columns_reached = [&]() {
        for (size_t i = 0; i < q->insert_columns.size(); ++i)
            if (q->insert_columns[i] == not_a_column)
                return view_column(q->rtable[0], implicit[i], 'i', s.loc) != nullptr;
        return true;
    };
    // The columns given, or all live ones in order.
    if (s.columns.empty() && view)
    {
        for (const std::string& name : q->rtable[0].view_names)
        {
            const bound::expr& x = *q->rtable[0].view_exprs[implicit.size()];
            implicit.push_back(name);
            q->insert_columns.push_back(x.k == bound::kind::column && static_cast<const bound::column&>(x).levels_up == 0
                                            ? static_cast<uint16_t>(static_cast<const bound::column&>(x).attno - 1)
                                            : not_a_column);
        }
    }
    else if (s.columns.empty())
    {
        for (size_t i = 0; i < r->columns.size(); ++i)
            if (!r->columns[i].dropped)
                q->insert_columns.push_back(static_cast<uint16_t>(i));
    }
    // INSERT INTO t (c.f, c.g): each listed entry's column slot and field path; entries of one column share its slot.
    std::vector<size_t> entry_slot;
    std::vector<std::vector<std::string>> entry_path;
    bool paths = false;
    if (!s.columns.empty())
        for (const std::string& c : s.columns)
        {
            const size_t ci = static_cast<size_t>(&c - s.columns.data());
            const ast::loc_t at_c = ci < s.column_locs.size() ? s.column_locs[ci] : s.loc;
            std::vector<std::string> path;
            if (ci < s.column_indirection.size())
                for (const ast::expr_ptr& x : s.column_indirection[ci])
                {
                    if (x->kind == ast::expr_kind::subscript)
                        return fail("0A000", "INSERT into an array element of column \"" + c + "\" is not supported",
                                    s.loc);
                    path.push_back(static_cast<const ast::constant&>(*x).value);
                }
            int at = -1;
            if (view)
            {
                const column_desc* col = view_column(q->rtable[0], c, 'i', at_c);
                if (!col)
                    return false;
                at = col->attnum - 1;
            }
            for (size_t i = 0; !view && i < r->columns.size(); ++i)
                if (!r->columns[i].dropped && (r->columns[i].name == c || (m_cx.mysql && fold_equal(r->columns[i].name, c))))
                    at = static_cast<int>(i);
            if (at < 0)
                return fail("42703", "column \"" + c + "\" of relation \"" + r->name + "\" does not exist", at_c);
            const auto seen = std::find(q->insert_columns.begin(), q->insert_columns.end(), static_cast<uint16_t>(at));
            if (seen != q->insert_columns.end())
            {
                const size_t slot = static_cast<size_t>(seen - q->insert_columns.begin());
                bool earlier_path = false;
                for (size_t k = 0; k < entry_slot.size(); ++k)
                    earlier_path = earlier_path || (entry_slot[k] == slot && !entry_path[k].empty());
                if (path.empty() || !earlier_path)
                    return fail("42701", "column \"" + c + "\" specified more than once", at_c);
                entry_slot.push_back(slot);
            }
            else
            {
                entry_slot.push_back(q->insert_columns.size());
                q->insert_columns.push_back(static_cast<uint16_t>(at));
            }
            paths = paths || !path.empty();
            entry_path.push_back(std::move(path));
        }
    if (!paths)
    {
        entry_slot.clear();
        entry_path.clear();
    }
    // One entry's value into its slot: the column's own, or its field set on what the slot holds so far.
    const auto into_slot = [&](size_t i, bound::expr_ptr b, std::vector<bound::expr_ptr>& slots, ast::loc_t loc) {
        const size_t slot = entry_slot[i];
        const column_desc& col = r->columns[q->insert_columns[slot]];
        if (entry_path[i].empty())
        {
            if (b->k == bound::kind::default_)
                b->type = col.type;
            else if (!assign(b, col, loc))
                return false;
            slots[slot] = std::move(b);
            return true;
        }
        if (b->k == bound::kind::default_)
            return fail("0A000", "DEFAULT for a field of a composite column is not supported", loc);
        bound::expr_ptr base = std::move(slots[slot]);
        if (!base)
        {
            auto n = make<bound::constant>();
            n->null = true;
            n->type = col.type;
            n->loc = loc;
            base = std::move(n);
        }
        return assign_field(std::move(base), col.type, entry_path[i], 0, std::move(b), col.name, loc, slots[slot]);
    };
    // The source: VALUES rows coerced to the columns, or a query whose targets are.
    if (s.default_values)
        q->insert_columns.clear();
    else if (s.source)
    {
        if (s.source->t == ast::select_stmt::type::values && !s.source->with && s.source->order_by.empty() &&
            !s.source->limit)
        {
            range_entry e;
            e.t = range_entry::type::values;
            e.alias = "*VALUES*";
            // Without a column list, fewer values fill the first columns and the rest take their defaults.
            if (s.columns.empty() && !s.source->values.empty() && s.source->values.front().size() < q->insert_columns.size())
                q->insert_columns.resize(s.source->values.front().size());
            if (!view_columns_reached())
                return false;
            for (const auto& row : s.source->values)
            {
                // At the row's opening parenthesis, as Postgres points at the list that differs.
                if (row.size() != s.source->values.front().size())
                    return fail("42601", "VALUES lists must all be the same length",
                                row.empty() || row[0]->loc == 0 ? s.loc : row[0]->loc - 1);
                const size_t entries = paths ? entry_slot.size() : q->insert_columns.size();
                if (row.size() > entries)
                    return fail("42601", "INSERT has more expressions than target columns", s.loc);
                if (row.size() < entries)
                    return fail("42601", "INSERT has more target columns than expressions", s.loc);
                std::vector<bound::expr_ptr> brow;
                if (paths)
                {
                    brow.resize(q->insert_columns.size());
                    for (size_t i = 0; i < row.size(); ++i)
                    {
                        bound::expr_ptr b;
                        if (!expr(*row[i], sc, place::values, b) || !into_slot(i, std::move(b), brow, start_of(*row[i])))
                            return false;
                    }
                    e.values.push_back(std::move(brow));
                    continue;
                }
                for (size_t i = 0; i < row.size(); ++i)
                {
                    bound::expr_ptr b;
                    if (!expr(*row[i], sc, place::values, b))
                        return false;
                    const column_desc& col = r->columns[q->insert_columns[i]];
                    if (b->k != bound::kind::default_)
                    {
                        if (col.ident == column_desc::identity::always &&
                            s.over != ast::insert_statement::overriding::system)
                        {
                            fail_detail("428C9", "cannot insert a non-DEFAULT value into column \"" + col.name + "\"",
                                        0, "Column \"" + col.name + "\" is an identity column defined as GENERATED ALWAYS.");
                            m_err.hint = "Use OVERRIDING SYSTEM VALUE to override.";
                            return false;
                        }
                        if (col.generated_sql)
                            return fail_detail("428C9", "cannot insert a non-DEFAULT value into column \"" + col.name + "\"",
                                               0, "Column \"" + col.name + "\" is a generated column.");
                        if (!assign(b, col, start_of(*row[i])))
                            return false;
                    }
                    else
                        b->type = col.type;
                    brow.push_back(std::move(b));
                }
                e.values.push_back(std::move(brow));
            }
            for (const uint16_t c : q->insert_columns)
            {
                e.names.push_back(r->columns[c].name);
                e.types.push_back(r->columns[c].type);
            }
            const uint16_t rte = static_cast<uint16_t>(q->rtable.size());
            q->rtable.push_back(std::move(e));
            q->from.items.push_back(rte);
            for (size_t i = 0; i < q->insert_columns.size(); ++i)
            {
                target_entry t;
                t.e = column_of(*q, rte, static_cast<uint16_t>(i + 1), 0, s.loc);
                t.name = r->columns[q->insert_columns[i]].name;
                q->targets.push_back(std::move(t));
            }
        }
        else
        {
            range_entry e;
            e.t = range_entry::type::subquery;
            e.alias = "*SELECT*";
            m_insert_leaf = true;
            if (!select(*s.source, nullptr, e.sub, &sc))
                return false;
            std::vector<target_entry*> ts;
            for (auto& t : e.sub->targets)
                if (!t.junk)
                    ts.push_back(&t);
            if (ts.size() > (paths ? entry_slot.size() : q->insert_columns.size()))
                return fail("42601", "INSERT has more expressions than target columns", s.loc);
            if (s.columns.empty() && ts.size() < q->insert_columns.size())
                q->insert_columns.resize(ts.size());
            const size_t entries = paths ? entry_slot.size() : q->insert_columns.size();
            if (!view_columns_reached())
                return false;
            if (ts.size() < entries)
                return fail("42601", "INSERT has more target columns than expressions", s.loc);
            if (paths)
            {
                // The query's columns as they are, put together into the slots by the targets above them.
                for (size_t i = 0; i < ts.size(); ++i)
                {
                    if (ts[i]->e->type.oid == types::unknown &&
                        !coerce(ts[i]->e, {types::text, -1}, cast_context::implicit, s.loc))
                        return false;
                    e.names.push_back(s.columns[i]);
                    e.types.push_back(ts[i]->e->type);
                }
                const uint16_t rte = static_cast<uint16_t>(q->rtable.size());
                q->rtable.push_back(std::move(e));
                q->from.items.push_back(rte);
                std::vector<bound::expr_ptr> slots(q->insert_columns.size());
                for (size_t i = 0; i < ts.size(); ++i)
                    if (!into_slot(i, column_of(*q, rte, static_cast<uint16_t>(i + 1), 0, s.loc), slots, s.loc))
                        return false;
                for (size_t k = 0; k < slots.size(); ++k)
                {
                    target_entry t;
                    t.e = std::move(slots[k]);
                    t.name = r->columns[q->insert_columns[k]].name;
                    q->targets.push_back(std::move(t));
                }
            }
            else
            {
                for (size_t i = 0; i < ts.size(); ++i)
                {
                    const column_desc& col = r->columns[q->insert_columns[i]];
                    if (!assign(ts[i]->e, col, s.loc))
                        return false;
                    e.names.push_back(col.name);
                    e.types.push_back(col.type);
                }
                const uint16_t rte = static_cast<uint16_t>(q->rtable.size());
                q->rtable.push_back(std::move(e));
                q->from.items.push_back(rte);
                for (size_t i = 0; i < ts.size(); ++i)
                {
                    target_entry t;
                    t.e = column_of(*q, rte, static_cast<uint16_t>(i + 1), 0, s.loc);
                    t.name = q->rtable[rte].names[i];
                    q->targets.push_back(std::move(t));
                }
            }
        }
    }
    if (m_cx.mysql)
        for (size_t k = 0; k < q->targets.size() && k < q->insert_columns.size(); ++k)
            if (const column_desc& col = r->columns[q->insert_columns[k]];
                col.ident != column_desc::identity::none && !my_auto_increment(q->targets[k].e, col, s.loc))
                return false;
    // ON CONFLICT: the arbiter is the unique index whose columns are the target's, or the constraint named.
    bool no_arbiter = false;
    if (s.conflict)
    {
        if (s.conflict->do_select && s.returning.targets.empty())
            return fail("42601", "ON CONFLICT DO SELECT requires a RETURNING clause", s.conflict->loc);
        conflict_clause cc;
        // Postgres' infer_arbiter_indexes: every valid unique index whose key is the target's columns and expressions
        // (in any order, a collation or opclass named matching that part), and whose predicate WHERE implies.
        if (!s.conflict->constraint.empty())
        {
            bool found = false;
            for (const constraint_desc& c : r->constraints)
                if (c.name == s.conflict->constraint)
                {
                    found = true;
                    if (c.k != constraint_desc::kind::unique && c.k != constraint_desc::kind::primary &&
                        c.k != constraint_desc::kind::exclusion)
                        return fail("42809", "constraint in ON CONFLICT clause has no associated index", s.loc);
                    // An exclusion constraint names no row to update or return, as infer_arbiter_indexes refuses it.
                    if (c.k == constraint_desc::kind::exclusion && (s.conflict->do_update || s.conflict->do_select))
                        return fail("42809", std::string("ON CONFLICT DO ") +
                                                 (s.conflict->do_update ? "UPDATE" : "SELECT") +
                                                 " not supported with exclusion constraints", s.loc);
                    for (size_t i = 0; i < r->indexes.size(); ++i)
                        if (r->indexes[i].id == c.index)
                            cc.arbiters.push_back(r->indexes[i].primary ? -1 : static_cast<int>(i));
                }
            if (!found)
                return fail("42704", "constraint \"" + s.conflict->constraint + "\" for table \"" + r->name +
                                         "\" does not exist", s.loc);
        }
        else if (!s.conflict->target.empty())
        {
            // The target's columns, and its expressions as the catalog would keep them.
            auto rel_sp = std::make_shared<relation_desc>(*r);
            std::set<int16_t> want;
            std::vector<std::string> want_exprs;
            for (const ast::index_elem& ie : s.conflict->target)
            {
                if (!ie.column.empty())
                {
                    const column_desc* c = r->column(ie.column);
                    if (!c)
                        return fail("42703", "column \"" + ie.column + "\" does not exist", s.loc);
                    want.insert(c->attnum);
                    continue;
                }
                // An expression binds over the target as an index expression does, its errors placed in the statement.
                bound::expr_ptr b;
                if (!bind_expression(*ie.e, rel_sp, m_cx, std::nullopt, b, m_err, expression_kind::index_expression))
                    return false;
                want_exprs.push_back(ast::to_sql(*ie.e));
            }
            std::sort(want_exprs.begin(), want_exprs.end());
            want_exprs.erase(std::unique(want_exprs.begin(), want_exprs.end()), want_exprs.end());
            const auto same_part = [](const ast::index_elem& ie, const index_desc& x, size_t k) {
                const std::string coll = ie.collation.parts.empty() ? std::string() : ie.collation.last();
                const std::string opc = ie.opclass.parts.empty() ? std::string() : ie.opclass.last();
                return (coll.empty() || (k < x.collation.size() && x.collation[k] == coll)) &&
                       (opc.empty() || (k < x.opclass.size() && x.opclass[k] == opc));
            };
            for (size_t i = 0; i < r->indexes.size(); ++i)
            {
                const index_desc& x = r->indexes[i];
                if (!x.unique || !x.valid)
                    continue;
                std::set<int16_t> have;
                std::vector<std::string> have_exprs;
                for (size_t k = 0; k < x.columns.size(); ++k)
                {
                    if (x.columns[k] > 0)
                        have.insert(x.columns[k]);
                    else if (k < x.exprs.size())
                        have_exprs.push_back(x.exprs[k]);
                }
                std::sort(have_exprs.begin(), have_exprs.end());
                have_exprs.erase(std::unique(have_exprs.begin(), have_exprs.end()), have_exprs.end());
                if (have != want || have_exprs != want_exprs)
                    continue;
                // A collation or opclass the target names must be that of a part of the index over the same thing.
                bool parts = true;
                for (const ast::index_elem& ie : s.conflict->target)
                {
                    if (ie.collation.parts.empty() && ie.opclass.parts.empty())
                        continue;
                    bool any = false;
                    for (size_t k = 0; k < x.columns.size() && !any; ++k)
                    {
                        const bool same = !ie.column.empty()
                                              ? x.columns[k] > 0 && r->columns[static_cast<size_t>(x.columns[k] - 1)].name == ie.column
                                              : x.columns[k] == 0 && k < x.exprs.size() && x.exprs[k] == ast::to_sql(*ie.e);
                        any = same && same_part(ie, x, k);
                    }
                    parts = parts && any;
                }
                if (!parts)
                    continue;
                // A partial index arbitrates only where the target's WHERE says its predicate holds.
                std::vector<pending_equal> pending;
                if (x.where_sql &&
                    (!s.conflict->target_where || !implies(*s.conflict->target_where, *x.where_sql, &pending)))
                    continue;
                std::vector<bound::expr_ptr> guard;
                for (const pending_equal& pe : pending)
                {
                    std::vector<ast::statement_ptr> lit;
                    ast::parse_error perr;
                    scope none;
                    none.q = q.get();
                    bound::expr_ptr l, r, eq;
                    if (!ast::parse("SELECT " + pe.need_sql, lit, perr) || lit.size() != 1 ||
                        lit[0]->kind != ast::stmt_kind::select)
                        return fail("XX000", "the predicate of index \"" + x.name + "\" does not parse", s.loc);
                    const auto& sel = *static_cast<const ast::select_statement&>(*lit[0]).select;
                    if (!expr(*pe.have, none, place::conflict, l) ||
                        !expr(*sel.targets[0].value, none, place::conflict, r) ||
                        !op("=", std::move(l), std::move(r), s.loc, eq) || !boolean(eq, "WHERE", s.loc))
                        return false;
                    guard.push_back(std::move(eq));
                }
                cc.arbiters.push_back(x.primary ? -1 : static_cast<int>(i));
                cc.guards.push_back(std::move(guard));
            }
            // The planner's error in Postgres, so it comes after every error of the statement's analysis.
            no_arbiter = cc.arbiters.empty();
        }
        else if ((s.conflict->do_update || s.conflict->do_select) && !m_cx.mysql)
            return fail("42601", std::string("ON CONFLICT DO ") + (s.conflict->do_update ? "UPDATE" : "SELECT") +
                                     " requires inference specification or constraint name",
                        s.conflict->loc, "For example, ON CONFLICT (column_name).");
        else
        {
            cc.untargeted = true;
            // Every unique and exclusion index, as ExecCheckIndexConstraints reads them with no arbiter named; MySQL's
            // ON DUPLICATE KEY UPDATE updates the row a unique key finds alone.
            for (size_t i = 0; i < r->indexes.size(); ++i)
            {
                const index_desc& x = r->indexes[i];
                const bool exclusion = !s.conflict->do_update && std::any_of(r->constraints.begin(), r->constraints.end(), [&](const constraint_desc& c) {
                    return c.k == constraint_desc::kind::exclusion && c.index == x.id;
                });
                if ((x.unique || exclusion) && x.valid)
                    cc.arbiters.push_back(x.primary ? -1 : static_cast<int>(i));
            }
        }
        cc.do_update = s.conflict->do_update;
        cc.do_select = s.conflict->do_select;
        cc.lock = s.conflict->lock;
        if (cc.do_update || cc.do_select)
        {
            // EXCLUDED is the row that was proposed, a range entry of the target's columns.
            range_entry ex;
            ex.t = range_entry::type::relation;
            ex.rel = rel;
            ex.alias = "excluded";
            ex.in_from = false;
            ex.proposed = true;
            relation_columns(*r, ex);
            cc.excluded = static_cast<uint16_t>(q->rtable.size());
            q->rtable.push_back(std::move(ex));
            // DO SELECT locks the row it returns only with FOR UPDATE/SHARE, which takes the right to update.
            if (cc.do_update || cc.lock)
                q->rtable[0].required_rights |= acl_update;
            scope us;
            us.q = q.get();
            us.ctes = sc.ctes;
            us.cte_up = sc.cte_up;
            us.names = {{0, true, true}, {cc.excluded, true, false}};
            if (cc.do_update && !set_list(s.conflict->set, *r, q->rtable[0].alias, us, cc.set))
                return false;
            if (s.conflict->where && (!expr(*s.conflict->where, us, place::conflict, cc.where) ||
                                      !boolean(cc.where, "WHERE", s.conflict->where->loc)))
                return false;
        }
        q->on_conflict = std::move(cc);
    }
    sc.names = {{0, true, true}};
    if (!s.returning.targets.empty())
    {
        q->rtable[0].required_rights |= acl_select;
        if (!returning(s.returning, *q, sc))
            return false;
    }
    if (no_arbiter)
        return fail("42P10", "there is no unique or exclusion constraint matching the ON CONFLICT specification", s.loc);
    if (!target_security(*q))
        return false;
    q->param_types = m_params;
    out = std::move(q);
    return true;
}

bool binder::set_list(const std::vector<ast::set_clause>& set, const relation_desc& r, const std::string& refname,
                      scope& sc, std::vector<std::pair<uint16_t, bound::expr_ptr>>& out)
{
    for (const ast::set_clause& c : set)
    {
        const size_t n = c.columns.size();
        // Several columns take a ROW's items or one sub-select's columns, each its own.
        std::vector<const ast::expr*> values(n, nullptr);
        const ast::sublink_expr* multi = nullptr;
        if (n == 1 && c.value->kind != ast::expr_kind::row)
            values[0] = c.value.get();
        else if (c.value->kind == ast::expr_kind::row)
        {
            const auto& l = static_cast<const ast::list_expr&>(*c.value);
            if (l.items.size() != n)
                return fail("42601", "number of columns does not match number of values", c.value->loc);
            for (size_t k = 0; k < n; ++k)
                values[k] = l.items[k].get();
        }
        else if (c.value->kind == ast::expr_kind::sublink &&
                 static_cast<const ast::sublink_expr&>(*c.value).t == ast::sublink_expr::type::scalar)
            multi = static_cast<const ast::sublink_expr*>(c.value.get());
        else
            return fail("42601", "source for a multiple-column UPDATE item must be a sub-SELECT or ROW() expression",
                        c.value->loc);
        for (size_t k = 0; k < n; ++k)
        {
            const column_desc* col_through = nullptr;
            const std::string& name = c.columns[k];
            const std::vector<ast::expr_ptr>& ind = c.indirection[k];
            const range_entry& target = sc.q->rtable[0];
            if (target.through_view && !(col_through = view_column(target, name, 'u', c.loc)))
                return false;
            const column_desc* col = target.through_view ? col_through : r.column(name, m_cx.mysql);
            if (!col)
                return fail("42703", "column \"" + name + "\" of relation \"" + r.name + "\" does not exist", c.loc,
                            !ind.empty() && name == refname ? "SET target columns cannot be qualified with the relation name."
                                                            : "");
            bound::expr_ptr v;
            if (multi ? !multi_set_value(*multi, k, n, sc, v) : !expr(*values[k], sc, place::set, v))
                return false;
            const bool to_default = v->k == bound::kind::default_;
            if (col->generated_sql && !to_default)
                return fail_detail("428C9", "column \"" + col->name + "\" can only be updated to DEFAULT", 0,
                                   "Column \"" + col->name + "\" is a generated column.");
            if (col->ident == column_desc::identity::always && !to_default)
                return fail_detail("428C9", "column \"" + col->name + "\" can only be updated to DEFAULT", 0,
                                   "Column \"" + col->name + "\" is an identity column defined as GENERATED ALWAYS.");
            const uint16_t at = static_cast<uint16_t>(col->attnum - 1);
            auto prior = std::find_if(out.begin(), out.end(), [&](const auto& x) { return x.first == at; });
            if (ind.empty())
            {
                if (to_default)
                    v->type = col->type;
                else if (!assign(v, *col, values[k] ? start_of(*values[k]) : c.loc))
                    return false;
                if (prior != out.end())
                    return fail("42601", "multiple assignments to same column \"" + col->name + "\"", 0);
                out.emplace_back(at, std::move(v));
                continue;
            }
            if (col->type.oid == types::jsonb)
            {
                // j[k]...[k] = v: jsonb_subscript_assign(j, v, first is an integer, k...), a second one to the
                // same column applied to the first's result.
                if (to_default)
                    return fail("0A000", "DEFAULT for a jsonb element is not supported", c.loc);
                if (prior != out.end() && !is_array_assignment(*prior->second))
                    return fail("42601", "multiple assignments to same column \"" + col->name + "\"", 0);
                std::vector<bound::expr_ptr> args;
                args.push_back(prior != out.end() ? std::move(prior->second)
                                                  : column_of(*sc.q, 0, static_cast<uint16_t>(col->attnum), 0, c.loc));
                if (!coerce(v, col->type, cast_context::assignment, values[k] ? values[k]->loc : c.loc))
                    return false;
                args.push_back(std::move(v));
                args.push_back(nullptr);
                bool first_int = false;
                for (size_t i = 0; i < ind.size(); ++i)
                {
                    if (ind[i]->kind != ast::expr_kind::subscript)
                        return fail("42804", "cannot assign to field of column \"" + name + "\" because its type jsonb "
                                             "is not a composite type", c.loc);
                    const auto& sub = static_cast<const ast::subscript_expr&>(*ind[i]);
                    if (sub.slice)
                        return fail("42804", "jsonb subscript does not support slices",
                                    sub.upper ? sub.upper->loc : sub.lower ? sub.lower->loc : 0);
                    bound::expr_ptr key;
                    bool is_int = false;
                    if (!jsonb_key(*sub.lower, sc, place::set, key, is_int))
                        return false;
                    if (i == 0)
                        first_int = is_int;
                    args.push_back(std::move(key));
                }
                auto flag = std::make_unique<bound::constant>();
                flag->text = first_int ? "t" : "f";
                flag->type = {types::bool_, -1};
                flag->loc = c.loc;
                args[2] = std::move(flag);
                bound::expr_ptr call;
                if (!call_of("jsonb_subscript_assign", std::move(args), c.loc, call))
                    return false;
                if (prior != out.end())
                    prior->second = std::move(call);
                else
                    out.emplace_back(at, std::move(call));
                continue;
            }
            // c.f = x: c rebuilt with that field replaced, a second one to the same column applied to the first's.
            if (ind[0]->kind != ast::expr_kind::subscript && is_row_type(col->type.oid) &&
                col->type.oid != types::record)
            {
                if (to_default)
                    return fail("0A000", "DEFAULT for a field of a composite column is not supported", c.loc);
                std::vector<std::string> path;
                for (const ast::expr_ptr& x : ind)
                {
                    if (x->kind == ast::expr_kind::subscript)
                        return fail("0A000", "an assignment to a subscript of a field is not supported", c.loc);
                    path.push_back(static_cast<const ast::constant&>(*x).value);
                }
                if (prior != out.end() && prior->second->k != bound::kind::row)
                    return fail("42601", "multiple assignments to same column \"" + col->name + "\"", 0);
                bound::expr_ptr base = prior != out.end()
                                           ? std::move(prior->second)
                                           : column_of(*sc.q, 0, static_cast<uint16_t>(col->attnum), 0, c.loc);
                bound::expr_ptr result;
                if (!assign_field(std::move(base), col->type, path, 0, std::move(v), name, c.loc, result))
                    return false;
                if (prior != out.end())
                    prior->second = std::move(result);
                else
                    out.emplace_back(at, std::move(result));
                continue;
            }
            // a[i] = x and a[i:j] = b: the array with that part replaced, a second one to the same column applied
            // to the first's result.
            if (ind.size() > 1)
                return fail("0A000", "an assignment to a nested subscript or field is not supported", c.loc);
            if (ind[0]->kind != ast::expr_kind::subscript)
            {
                const auto& f = static_cast<const ast::constant&>(*ind[0]);
                return fail("42804", "cannot assign to field \"" + f.value + "\" of column \"" + name +
                                         "\" because its type " + format_type(col->type.oid, -1) +
                                         " is not a composite type",
                            c.loc);
            }
            const type_info* ti = type_of(col->type.oid);
            // point and box are fixed arrays of float8 and of point, from 0, as Postgres keeps them.
            const type_oid elem = col->type.oid == types::point ? types::float8
                                : col->type.oid == types::box  ? types::point
                                : ti                           ? ti->element
                                                               : 0;
            if (!elem)
                return fail("42804", "cannot subscript type " + format_type(col->type.oid, -1) +
                                         " because it does not support subscripting",
                            c.loc);
            if (to_default)
                return fail("0A000", "DEFAULT for an array element is not supported", c.loc);
            if (prior != out.end() && !is_array_assignment(*prior->second))
                return fail("42601", "multiple assignments to same column \"" + col->name + "\"", 0);
            const auto& sub = static_cast<const ast::subscript_expr&>(*ind[0]);
            std::vector<bound::expr_ptr> args;
            args.push_back(prior != out.end() ? std::move(prior->second)
                                              : column_of(*sc.q, 0, static_cast<uint16_t>(col->attnum), 0, c.loc));
            // A slice's missing bound is the array's own, given as the int4 range's end.
            const auto bound_of = [&](const ast::expr_ptr& x, int32_t missing, bound::expr_ptr& b) {
                if (!x)
                {
                    auto m = std::make_unique<bound::constant>();
                    m->text = std::to_string(missing);
                    m->type = {types::int4, -1};
                    m->loc = c.loc;
                    b = std::move(m);
                    return true;
                }
                return expr(*x, sc, place::set, b) && coerce(b, {types::int4, -1}, cast_context::assignment, x->loc);
            };
            bound::expr_ptr lo, hi;
            if (!bound_of(sub.lower, INT32_MIN, lo))
                return false;
            args.push_back(std::move(lo));
            if (sub.slice)
            {
                if (!bound_of(sub.upper, INT32_MAX, hi))
                    return false;
                args.push_back(std::move(hi));
            }
            if (sub.slice && is_geometric(col->type.oid))
                return fail("0A000", "slices of fixed-length arrays not implemented", c.loc);
            const type_ref want = sub.slice ? col->type : type_ref{elem, is_geometric(col->type.oid) ? -1 : col->type.typmod};
            if (!coerce(v, want, cast_context::assignment, values[k] ? values[k]->loc : c.loc))
                return false;
            args.push_back(std::move(v));
            std::vector<type_oid> types_of;
            for (const auto& x : args)
                types_of.push_back(x->type.oid);
            resolved rf;
            db_error e;
            if (!resolve_function(sub.slice ? "array_assign_slice" : "array_assign", types_of, rf, e))
                return fail(e.sqlstate, e.message, c.loc);
            auto call = std::make_unique<bound::call>();
            call->func = rf.func;
            call->args = std::move(args);
            call->type = col->type;
            call->loc = c.loc;
            if (prior != out.end())
                prior->second = std::move(call);
            else
                out.emplace_back(at, std::move(call));
        }
    }
    return true;
}

bool binder::multi_set_value(const ast::sublink_expr& s, size_t k, size_t n, scope& sc, bound::expr_ptr& out)
{
    // The sub-select is bound once per column with the other columns junk, so it runs once per column:
    // only where that cannot change what it gives.
    if (s.sub->t != ast::select_stmt::type::simple || s.sub->dist != ast::select_stmt::distinct::none)
        return fail("0A000", "a multiple-column SET from a sub-select with UNION, INTERSECT, EXCEPT or DISTINCT is not supported",
                    s.loc);
    const uint32_t volatile_before = m_volatile_calls;
    auto l = std::make_unique<bound::sublink>();
    l->loc = s.loc;
    if (!select(*s.sub, &sc, l->sub))
        return false;
    if (m_volatile_calls != volatile_before)
        return fail("0A000", "a multiple-column SET from a sub-select with volatile functions is not supported", s.loc);
    sc.q->has_sublinks = true;
    size_t seen = 0;
    type_ref t{types::text, -1};
    for (target_entry& te : l->sub->targets)
    {
        if (te.junk)
            continue;
        if (seen == k)
            t = te.e->type.oid == types::unknown ? type_ref{types::text, -1} : te.e->type;
        else
            te.junk = true;
        ++seen;
    }
    if (seen != n)
        return fail("42601", "number of columns does not match number of values", s.loc);
    l->t = bound::sublink::form::scalar;
    l->type = t;
    out = std::move(l);
    return true;
}

bool binder::update(const ast::update_statement& s, std::unique_ptr<query>& out, const scope* cte_up)
{
    m_my_writes = m_cx.mysql;
    if (!s.current_of.empty())
        return fail("0A000", "WHERE CURRENT OF is not supported", s.loc);
    auto q = std::make_unique<query>();
    q->cmd = query::command::update;
    scope sc;
    sc.q = q.get();
    sc.cte_up = cte_up;
    if (s.with && !with_clause(*s.with, sc, *q, !cte_up))
        return false;
    bound::expr_ptr view_qual;
    if (!dml_target(s.table, 'u', *q, view_qual))
        return false;
    const relation_desc* r = q->rtable[0].rel.get();
    q->rtable[0].alias = s.alias.empty() ? (q->rtable[0].through_view ? q->rtable[0].through_view->name : r->name)
                                         : s.alias;
    q->rtable[0].required_rights = acl_update;
    q->result_rte = 0;
    q->from.items.push_back(0);
    sc.names.push_back({0, true, true});
    from_binder fb{*this, sc, *q};
    for (const auto& f : s.from)
    {
        std::vector<visible> names;
        uint16_t rte = 0;
        if (!fb.item(*f, names, rte))
            return false;
        sc.names.insert(sc.names.end(), names.begin(), names.end());
        q->from.items.push_back(rte);
    }
    if (!set_list(s.set, *r, q->rtable[0].alias, sc, q->set))
        return false;
    // MySQL 8 moves an AUTO_INCREMENT counter past a value an UPDATE sets.
    if (m_cx.mysql)
        for (auto& [k, v] : q->set)
            if (r->columns[k].ident != column_desc::identity::none && v && !my_auto_increment(v, r->columns[k], s.loc, true))
                return false;
    if (s.where)
    {
        if (!expr(*s.where, sc, place::where, q->from.where) || !boolean(q->from.where, "WHERE", s.where->loc))
            return false;
        q->rtable[0].required_rights |= acl_select;
    }
    // Through a view, only the rows it shows.
    if (view_qual && q->from.where)
    {
        auto a = make<bound::list>(bound::kind::and_);
        a->type = {types::bool_, -1};
        a->args.push_back(std::move(view_qual));
        a->args.push_back(std::move(q->from.where));
        q->from.where = std::move(a);
    }
    else if (view_qual)
        q->from.where = std::move(view_qual);
    if (!s.returning.targets.empty())
    {
        q->rtable[0].required_rights |= acl_select;
        if (!returning(s.returning, *q, sc))
            return false;
    }
    if (!target_security(*q))
        return false;
    q->param_types = m_params;
    out = std::move(q);
    return true;
}

bool binder::remove(const ast::delete_statement& s, std::unique_ptr<query>& out, const scope* cte_up)
{
    m_my_writes = m_cx.mysql;
    if (!s.current_of.empty())
        return fail("0A000", "WHERE CURRENT OF is not supported", s.loc);
    auto q = std::make_unique<query>();
    q->cmd = query::command::delete_;
    scope sc;
    sc.q = q.get();
    sc.cte_up = cte_up;
    if (s.with && !with_clause(*s.with, sc, *q, !cte_up))
        return false;
    bound::expr_ptr view_qual;
    if (!dml_target(s.table, 'd', *q, view_qual))
        return false;
    q->view_checks.clear();
    const relation_desc* r = q->rtable[0].rel.get();
    q->rtable[0].alias = s.alias.empty() ? (q->rtable[0].through_view ? q->rtable[0].through_view->name : r->name)
                                         : s.alias;
    q->rtable[0].required_rights = acl_delete;
    q->result_rte = 0;
    q->from.items.push_back(0);
    sc.names.push_back({0, true, true});
    from_binder fb{*this, sc, *q};
    for (const auto& f : s.using_)
    {
        std::vector<visible> names;
        uint16_t rte = 0;
        if (!fb.item(*f, names, rte))
            return false;
        sc.names.insert(sc.names.end(), names.begin(), names.end());
        q->from.items.push_back(rte);
    }
    if (s.where)
    {
        if (!expr(*s.where, sc, place::where, q->from.where) || !boolean(q->from.where, "WHERE", s.where->loc))
            return false;
        q->rtable[0].required_rights |= acl_select;
    }
    // Through a view, only the rows it shows.
    if (view_qual && q->from.where)
    {
        auto a = make<bound::list>(bound::kind::and_);
        a->type = {types::bool_, -1};
        a->args.push_back(std::move(view_qual));
        a->args.push_back(std::move(q->from.where));
        q->from.where = std::move(a);
    }
    else if (view_qual)
        q->from.where = std::move(view_qual);
    if (!s.returning.targets.empty())
    {
        q->rtable[0].required_rights |= acl_select;
        if (!returning(s.returning, *q, sc))
            return false;
    }
    if (!target_security(*q))
        return false;
    q->param_types = m_params;
    out = std::move(q);
    return true;
}

// ── row security ────────────────────────────────────────────────────────────

// Whether row security filters `r` for `p`: 1 it does, 0 not (no policies on, a superuser, BYPASSRLS, the owner
// without FORCE), -1 where it would and row_security is off, with 42501 in `err`.
int row_security_state(const bind_context& cx, const relation_desc& r, const principal& p, bind_error& err)
{
    // A partitioned table's policies filter what is read through it; a leaf read by name has its own.
    if ((r.k != relation_desc::kind::table && r.k != relation_desc::kind::partitioned) || !r.row_security || p.superuser)
        return 0;
    if (const role_desc* d = role_catalog(*cx.catalog, cx.global.get()).role(p.user); d && d->bypassrls)
        return 0;
    const bool owner = p.has(r.owner);
    if (owner && !r.force_row_security)
        return 0;
    if (!cx.row_security)
    {
        err = bind_error{"42501", "query would be affected by row-level security policy for table \"" + r.name + "\"", {},
                         owner ? "To disable the policy for the table's owner, use ALTER TABLE NO FORCE ROW LEVEL SECURITY."
                               : "",
                         0};
        return -1;
    }
    return 1;
}

principal binder::policy_principal(const std::string* owner) const
{
    if (!owner && !m_view_owners.empty())
        owner = &m_view_owners.back();
    if (owner)
        return principal_of(role_catalog(*m_cx.catalog, m_cx.global.get()), *owner, false, m_cx.accounts.get());
    principal scratch;
    return who_of(m_cx, scratch);
}

bool binder::policy_expr(query& q, uint16_t rte, const relation_desc& r, const std::string& sql, bound::expr_ptr& out)
{
    if (std::find(m_policy_stack.begin(), m_policy_stack.end(), r.id) != m_policy_stack.end())
        return fail("42P17", "infinite recursion detected in policy for relation \"" + r.name + "\"", 0);
    std::vector<ast::statement_ptr> stmts;
    ast::parse_error pe;
    if (!ast::parse("SELECT " + sql, stmts, pe) || stmts.size() != 1 || stmts[0]->kind != ast::stmt_kind::select)
        return fail("XX000", "a policy of table \"" + r.name + "\" does not read: " + pe.message, 0);
    const auto& sel = static_cast<const ast::select_statement&>(*stmts[0]).select;
    if (!sel || sel->targets.size() != 1 || !sel->targets[0].value)
        return fail("XX000", "a policy of table \"" + r.name + "\" does not read", 0);
    // The entry stands for the table itself while the policy binds: its own name and its columns' own names.
    range_entry own;
    relation_columns(r, own);
    std::string alias = std::exchange(q.rtable[rte].alias, r.name);
    std::vector<std::string> names = std::exchange(q.rtable[rte].names, std::move(own.names));
    auto through = std::exchange(q.rtable[rte].through_view, nullptr);
    scope ps;
    ps.q = &q;
    ps.names = {{rte, true, true}};
    m_policy_stack.push_back(r.id);
    const bool ok = expr(*sel->targets[0].value, ps, place::where, out) && boolean(out, "POLICY", 0);
    m_policy_stack.pop_back();
    q.rtable[rte].alias = std::move(alias);
    q.rtable[rte].names = std::move(names);
    q.rtable[rte].through_view = std::move(through);
    m_rewritten.push_back(std::move(stmts[0]));
    // A place in the policy's text is no place in the statement's.
    if (!ok)
        m_err.position = 0;
    return ok;
}

bool binder::policy_quals(query& q, uint16_t rte, const relation_desc& r, char cmd, const principal& p, bool for_check,
                          std::vector<std::pair<std::string, bound::expr_ptr>>& out)
{
    std::vector<const policy_desc*> permissive, restrictive;
    for (const policy_desc& d : r.policies)
    {
        if (d.command != '*' && d.command != cmd)
            continue;
        bool takes = d.roles.empty();
        for (const std::string& role : d.roles)
            takes = takes || p.has(role);
        if (takes)
            (d.permissive ? permissive : restrictive).push_back(&d);
    }
    // A check takes WITH CHECK, and USING where a policy has none.
    const auto text = [&](const policy_desc& d) -> const std::optional<std::string>& {
        return for_check && d.check_sql ? d.check_sql : d.using_sql;
    };
    std::vector<bound::expr_ptr> any;
    for (const policy_desc* d : permissive)
        if (const auto& t = text(*d))
        {
            bound::expr_ptr e;
            if (!policy_expr(q, rte, r, *t, e))
                return false;
            any.push_back(std::move(e));
        }
    if (any.empty())
    {
        auto no = make<bound::constant>();
        no->type = {types::bool_, -1};
        no->text = "f";
        out.emplace_back(std::string(), std::move(no));
        return true;
    }
    bound::expr_ptr either;
    if (any.size() == 1)
        either = std::move(any[0]);
    else
    {
        auto o = make<bound::list>(bound::kind::or_);
        o->type = {types::bool_, -1};
        o->args = std::move(any);
        either = std::move(o);
    }
    out.emplace_back(std::string(), std::move(either));
    for (const policy_desc* d : restrictive)
        if (const auto& t = text(*d))
        {
            bound::expr_ptr e;
            if (!policy_expr(q, rte, r, *t, e))
                return false;
            out.emplace_back(d->name, std::move(e));
        }
    return true;
}

bool binder::from_security(query& q, uint16_t rte, bool lock)
{
    const std::shared_ptr<const relation_desc> rel = q.rtable[rte].rel;
    if (q.rtable[rte].t != range_entry::type::relation || !rel || q.rtable[rte].proposed)
        return true;
    const principal p = policy_principal();
    bind_error be;
    const int state = row_security_state(m_cx, *rel, p, be);
    if (state < 0)
        return fail(be.sqlstate, be.message, 0, be.hint);
    if (state == 0)
        return true;
    std::vector<std::pair<std::string, bound::expr_ptr>> quals;
    if (!policy_quals(q, rte, *rel, lock ? 'w' : 'r', p, false, quals))
        return false;
    // FOR UPDATE's: the UPDATE policies' go before the SELECT ones the entry already has.
    auto& sq = q.rtable[rte].security_quals;
    std::vector<bound::expr_ptr> add;
    for (auto& [name, x] : quals)
        add.push_back(std::move(x));
    sq.insert(lock ? sq.begin() : sq.end(), std::make_move_iterator(add.begin()), std::make_move_iterator(add.end()));
    return true;
}

bool binder::target_security(query& q)
{
    const std::shared_ptr<const relation_desc> rel = q.rtable[q.result_rte].rel;
    if (!rel)
        return true;
    // Through a view, its owner's: the view reaches the table with its owner's rights.
    const auto& ov = q.rtable[q.result_rte].owner_view;
    const principal p = policy_principal(q.rtable[q.result_rte].through_view && ov ? &ov->owner : nullptr);
    bind_error be;
    const int state = row_security_state(m_cx, *rel, p, be);
    if (state < 0)
        return fail(be.sqlstate, be.message, 0, be.hint);
    if (state == 0)
        return true;
    const bool reads = q.rtable[q.result_rte].required_rights & acl_select;
    using C = query::command;
    using W = query::policy_check::when;
    const char cmd = q.cmd == C::insert ? 'a' : q.cmd == C::update ? 'w' : 'd';
    std::vector<std::pair<std::string, bound::expr_ptr>> v;
    if (q.cmd == C::update || q.cmd == C::delete_)
    {
        // The rows it may change, and of those the ones it may see where it reads them (WHERE, RETURNING).
        if (!policy_quals(q, q.result_rte, *rel, cmd, p, false, v) ||
            (reads && !policy_quals(q, q.result_rte, *rel, 'r', p, false, v)))
            return false;
        for (auto& [name, x] : v)
            q.rtable[q.result_rte].security_quals.push_back(std::move(x));
        v.clear();
    }
    const auto checks = [&](char c, bool for_check, W w) {
        if (!policy_quals(q, q.result_rte, *rel, c, p, for_check, v))
            return false;
        for (auto& [name, x] : v)
            q.policy_checks.push_back({rel->name, name, w, std::move(x)});
        v.clear();
        return true;
    };
    if (q.cmd == C::insert || q.cmd == C::update)
        if (!checks(cmd, true, W::row) || (reads && !checks('r', false, W::row)))
            return false;
    if (q.cmd == C::insert && q.on_conflict && q.on_conflict->do_update)
        if (!checks('w', false, W::conflict_existing) || (reads && !checks('r', false, W::conflict_existing)) ||
            !checks('w', true, W::conflict_new) || (reads && !checks('r', false, W::conflict_new)))
            return false;
    // DO SELECT: the existing row must pass the SELECT policies, and with a lock the UPDATE ones too.
    if (q.cmd == C::insert && q.on_conflict && q.on_conflict->do_select)
        if ((q.on_conflict->lock && !checks('w', false, W::conflict_existing)) ||
            !checks('r', false, W::conflict_existing))
            return false;
    return true;
}

// ── rights ──────────────────────────────────────────────────────────────────

bool binder::check_rights(const query& q)
{
    if (m_cx.superuser)
        return true;
    principal scratch;
    return check_rights(q, who_of(m_cx, scratch));
}

bool binder::check_rights(const query& q, const principal& p)
{
    if (p.superuser)
        return true;
    const catalog_view& cat = *m_cx.catalog;
    for (const range_entry& e : q.rtable)
    {
        // Through a view: its rights are the statement's, and its owner's reach the table under it.
        if (e.through_view && e.required_rights)
        {
            const relation_desc& v = *e.through_view;
            if ((rights_of(cat, v.id, acl::object::table, v.owner, p) & e.required_rights) != e.required_rights)
                return fail("42501", "permission denied for view " + v.name, 0);
            const principal owner =
                principal_of(role_catalog(cat, m_cx.global.get()), e.owner_view->owner, false, m_cx.accounts.get());
            if (!owner.superuser &&
                (rights_of(cat, e.rel->id, acl::object::table, e.rel->owner, owner) & e.required_rights) !=
                    e.required_rights)
                return fail("42501", "permission denied for table " + e.rel->name, 0);
            continue;
        }
        const relation_desc* rel = e.t == range_entry::type::relation ? e.rel.get() : e.view.get();
        // pg_authid holds the password verifiers: a superuser's alone.
        if (rel && rel->k == relation_desc::kind::system && rel->name == "pg_authid")
            return fail("42501", "permission denied for table pg_authid", 0);
        // The system catalogs are readable by everyone, as Postgres grants them to PUBLIC.
        if (rel && e.required_rights && rel->k != relation_desc::kind::system)
        {
            const acl::object k = rel->k == relation_desc::kind::sequence ? acl::object::sequence : acl::object::table;
            if ((rights_of(cat, rel->id, k, rel->owner, p) & e.required_rights) != e.required_rights)
                return fail("42501", "permission denied for " + relation_kind_name(*rel) + " " + rel->name, 0);
            if (const schema_desc* sc = cat.schema(rel->schema);
                sc && !(rights_of(cat, sc->id, acl::object::schema, sc->owner, p) & acl::usage))
                return fail("42501", "permission denied for schema " + sc->name, 0);
        }
        // A view's query reads with its owner's rights, as Postgres' rewriter checks them.
        if (e.sub && e.view)
        {
            const principal owner = principal_of(role_catalog(cat, m_cx.global.get()), e.view->owner, false, m_cx.accounts.get());
            if (!check_rights(*e.sub, owner))
                return false;
        }
        else if (e.sub && !check_rights(*e.sub, p))
            return false;
    }
    for (const cte_entry& c : q.ctes)
        if (!check_rights(*c.q, p))
            return false;
    for (const query* sub : q.sublinks)
        if (!check_rights(*sub, p))
            return false;
    if (q.set_left && (!check_rights(*q.set_left, p) || !check_rights(*q.set_right, p)))
        return false;
    return true;
}

}   // namespace detail

bool view_updatability(const std::shared_ptr<const relation_desc>& v, const bind_context& cx, std::vector<bool>& columns,
                       std::string* why)
{
    bind_error err;
    detail::binder b(cx, err);
    query q;
    bound::expr_ptr qual;
    if (!b.view_target(v, q, qual, 0))
    {
        if (why)
            *why = err.sqlstate == "55000" ? err.detail : err.message;
        return false;
    }
    columns.clear();
    for (const bound::expr_ptr& x : q.rtable[0].view_exprs)
        columns.push_back(x->k == bound::kind::column && static_cast<const bound::column&>(*x).levels_up == 0);
    return true;
}


namespace
{

// The conjuncts of an expression as the deparser writes them, AND flattened.
void conjunct_texts(const ast::expr& e, std::vector<std::string>& out)
{
    if (e.kind == ast::expr_kind::and_)
    {
        for (const auto& a : static_cast<const ast::bool_expr&>(e).args)
            conjunct_texts(*a, out);
        return;
    }
    out.push_back(ast::to_sql(e));
}

void conjuncts(const ast::expr& e, std::vector<const ast::expr*>& out)
{
    if (e.kind == ast::expr_kind::and_)
    {
        for (const auto& a : static_cast<const ast::bool_expr&>(e).args)
            conjuncts(*a, out);
        return;
    }
    out.push_back(&e);
}

// `x op n` with a number n: x's text, the operator and n; false for any other form.
bool bound_of(const ast::expr& e, std::string& x, std::string& op, double& n)
{
    if (e.kind != ast::expr_kind::op)
        return false;
    const auto& o = static_cast<const ast::op_expr&>(e);
    if (!o.left || !o.right || !o.op_schema.parts.empty() ||
        (o.op != "<" && o.op != "<=" && o.op != ">" && o.op != ">=" && o.op != "="))
        return false;
    const ast::expr* r = o.right.get();
    double sign = 1;
    if (r->kind == ast::expr_kind::op && static_cast<const ast::op_expr&>(*r).op == "-" &&
        !static_cast<const ast::op_expr&>(*r).left)
    {
        sign = -1;
        r = static_cast<const ast::op_expr&>(*r).right.get();
    }
    if (r->kind != ast::expr_kind::constant)
        return false;
    const auto& c = static_cast<const ast::constant&>(*r);
    if (c.t != ast::constant::type::integer && c.t != ast::constant::type::numeric)
        return false;
    char* end = nullptr;
    n = sign * std::strtod(c.value.c_str(), &end);
    if (!end || *end)
        return false;
    x = ast::to_sql(*o.left);
    op = o.op;
    return true;
}

// Whether `have` (x op1 a) implies `need` (x op2 b), as predicate_implied_by's btree rules over one expression.
bool bound_implies(const ast::expr& have, const ast::expr& need)
{
    std::string hx, ho, nx, no;
    double a = 0, b = 0;
    if (!bound_of(have, hx, ho, a) || !bound_of(need, nx, no, b) || hx != nx)
        return false;
    const bool lo = no == ">" || no == ">=", hi = no == "<" || no == "<=";
    if (ho == "=")
        return no == "=" ? a == b : no == ">" ? a > b : no == ">=" ? a >= b : no == "<" ? a < b : a <= b;
    if (lo && (ho == ">" || ho == ">="))
        return a > b || (a == b && (no == ">=" || ho == ">"));
    if (hi && (ho == "<" || ho == "<="))
        return a < b || (a == b && (no == "<=" || ho == "<"));
    return false;
}

// A literal or a parameter, under any casts; `literal` refuses the parameter.
bool value_side(const ast::expr& e, bool literal)
{
    if (e.kind == ast::expr_kind::cast)
        return value_side(*static_cast<const ast::cast_expr&>(e).arg, literal);
    return e.kind == ast::expr_kind::constant || (!literal && e.kind == ast::expr_kind::param);
}

// `have` as `x = v` and `need` as `x = c` over the same x: v and c, whose equality the run decides.
bool equal_sides(const ast::expr& have, const ast::expr& need, const ast::expr*& hv, const ast::expr*& nv)
{
    if (have.kind != ast::expr_kind::op || need.kind != ast::expr_kind::op)
        return false;
    const auto& h = static_cast<const ast::op_expr&>(have);
    const auto& n = static_cast<const ast::op_expr&>(need);
    if (h.op != "=" || n.op != "=" || !h.op_schema.parts.empty() || !n.op_schema.parts.empty() || !h.left || !n.left)
        return false;
    for (const auto& [hx, hy] : {std::pair{h.left.get(), h.right.get()}, std::pair{h.right.get(), h.left.get()}})
        for (const auto& [nx, ny] : {std::pair{n.left.get(), n.right.get()}, std::pair{n.right.get(), n.left.get()}})
            if (value_side(*hy, false) && !value_side(*hx, false) && value_side(*ny, true) &&
                ast::to_sql(*hx) == ast::to_sql(*nx))
            {
                hv = hy;
                nv = ny;
                return true;
            }
    return false;
}

}   // namespace

// A partial index's predicate (its catalog text) implied by a WHERE: each of its conjuncts is one of the WHERE's or
// follows from one by a bound (x > 1 gives x > 0), the part of Postgres' predicate_implied_by ON CONFLICT needs.
bool implies(const ast::expr& where, const std::string& predicate_sql, std::vector<pending_equal>* pending)
{
    std::vector<ast::statement_ptr> stmts;
    ast::parse_error pe;
    if (!ast::parse("SELECT " + predicate_sql, stmts, pe) || stmts.size() != 1 ||
        stmts[0]->kind != ast::stmt_kind::select)
        return false;
    const auto& sel = *static_cast<const ast::select_statement&>(*stmts[0]).select;
    if (sel.targets.size() != 1)
        return false;
    std::vector<const ast::expr*> have, need;
    conjuncts(where, have);
    conjuncts(*sel.targets[0].value, need);
    std::vector<std::string> texts;
    conjunct_texts(where, texts);
    return std::all_of(need.begin(), need.end(), [&](const ast::expr* n) {
        if (std::find(texts.begin(), texts.end(), ast::to_sql(*n)) != texts.end() ||
            std::any_of(have.begin(), have.end(), [&](const ast::expr* h) { return bound_implies(*h, *n); }))
            return true;
        if (!pending)
            return false;
        for (const ast::expr* h : have)
        {
            const ast::expr *hv = nullptr, *nv = nullptr;
            if (equal_sides(*h, *n, hv, nv))
            {
                pending->push_back({hv, ast::to_sql(*nv)});
                return true;
            }
        }
        return false;
    });
}

std::string relation_kind_name(const relation_desc& r)
{
    switch (r.k)
    {
    case relation_desc::kind::view: return "view";
    case relation_desc::kind::materialized_view: return "materialized view";
    case relation_desc::kind::sequence: return "sequence";
    case relation_desc::kind::composite: return "composite type";
    default: return "table";
    }
}

const principal& who_of(const bind_context& cx, principal& scratch)
{
    if (!cx.who.roles.empty())
        return cx.who;
    scratch.user = cx.user;
    scratch.superuser = cx.superuser;
    scratch.roles = {cx.user};
    return scratch;
}

bool row_security_applies(const bind_context& cx, const relation_desc& r, bool& on, bind_error& err)
{
    principal scratch;
    const int state = detail::row_security_state(cx, r, who_of(cx, scratch), err);
    on = state > 0;
    return state >= 0;
}

bool check_relation_rights(const bind_context& cx, const relation_desc& r, uint32_t rights, bind_error& err)
{
    principal scratch;
    const principal& p = who_of(cx, scratch);
    if (cx.superuser || p.superuser || r.k == relation_desc::kind::system)
        return true;
    const acl::object k = r.k == relation_desc::kind::sequence ? acl::object::sequence : acl::object::table;
    if ((rights_of(*cx.catalog, r.id, k, r.owner, p) & rights) != rights)
    {
        err.sqlstate = "42501";
        err.message = "permission denied for " + relation_kind_name(r) + " " + r.name;
        return false;
    }
    if (const schema_desc* sc = cx.catalog->schema(r.schema);
        sc && !(rights_of(*cx.catalog, sc->id, acl::object::schema, sc->owner, p) & acl::usage))
    {
        err.sqlstate = "42501";
        err.message = "permission denied for schema " + sc->name;
        return false;
    }
    return true;
}

bool bind_expression(std::string_view sql, std::shared_ptr<const relation_desc> rel, const bind_context& cx,
                     std::optional<type_ref> want, bound::expr_ptr& out, bind_error& err, expression_kind kind)
{
    std::vector<ast::statement_ptr> stmts;
    ast::parse_error pe;
    const std::string text = "SELECT " + std::string(sql);
    if (!ast::parse(text, stmts, pe) || stmts.size() != 1 || stmts[0]->kind != ast::stmt_kind::select)
    {
        err.sqlstate = "XX000";
        err.message = "the catalog's expression does not parse: " + std::string(sql);
        return false;
    }
    const auto& sel = *static_cast<const ast::select_statement&>(*stmts[0]).select;
    if (sel.targets.size() != 1)
    {
        err.sqlstate = "XX000";
        err.message = "the catalog's expression is not one expression: " + std::string(sql);
        return false;
    }
    if (bind_expression(*sel.targets[0].value, std::move(rel), cx, want, out, err, kind))
        return true;
    // A place in the catalog's text, not in what the client wrote; a PL/pgSQL body's counts in "SELECT <sql>".
    if (kind != expression_kind::plpgsql)
        err.position = 0;
    return false;
}

bool bind_expression(const ast::expr& e, std::shared_ptr<const relation_desc> rel, const bind_context& cx,
                     std::optional<type_ref> want, bound::expr_ptr& out, bind_error& err, expression_kind kind)
{
    detail::binder b(cx, err);
    b.stored = kind != expression_kind::copy_where && kind != expression_kind::plpgsql;
    query q;
    detail::scope sc;
    sc.q = &q;
    if (rel)
    {
        range_entry re;
        re.t = range_entry::type::relation;
        re.rel = rel;
        re.alias = rel->name;
        for (const column_desc& c : rel->columns)
        {
            re.names.push_back(c.dropped ? std::string() : c.name);
            re.types.push_back(c.type);
        }
        q.rtable.push_back(std::move(re));
        sc.names.push_back({0, true, true});
    }
    using P = detail::place;
    static constexpr P places[] = {P::check, P::column_default, P::index_expression, P::index_predicate, P::generated,
                                   P::copy_where, P::target, P::partition_expression};
    if (!b.expr(e, sc, places[static_cast<size_t>(kind)], out))
        return false;
    if (want)
        return b.coerce(out, *want, cast_context::assignment, 0);
    if (out->type.oid == types::unknown)
        return b.coerce(out, {types::text, -1}, cast_context::implicit, 0);
    return true;
}

bool bind_body_expression(std::string_view sql, const pl_frame& frame, size_t params, std::string_view fn,
                          bool volatile_, const bind_context& cx, std::optional<type_ref> want, bound::expr_ptr& out, bind_error& err)
{
    std::vector<ast::statement_ptr> stmts;
    ast::parse_error pe;
    const std::string text = "SELECT " + std::string(sql);
    if (!ast::parse(text, stmts, pe) || stmts.size() != 1 || stmts[0]->kind != ast::stmt_kind::select ||
        static_cast<const ast::select_statement&>(*stmts[0]).select->targets.size() != 1)
    {
        err.sqlstate = pe.sqlstate.empty() ? "42601" : pe.sqlstate;
        err.message = pe.message.empty() ? "syntax error at or near \"" + std::string(sql) + "\"" : pe.message;
        return false;
    }
    // The variables are the columns of the function's frame one level out; the caller's parameters are not read.
    bind_context bcx = cx;
    bcx.frame = nullptr;
    bcx.calling = nullptr;
    detail::binder b(bcx, err);
    query fq;
    range_entry re;
    re.t = range_entry::type::values;
    re.alias = std::string(fn);
    // A record's fields are no variables of their own: each record is a relation of its fields beside the frame.
    for (const pl_frame::slot& sl : frame.slots)
    {
        re.names.push_back(sl.record.empty() ? sl.name : std::string(pl_frame::hidden));
        re.types.push_back(sl.type);
    }
    fq.rtable.push_back(std::move(re));
    detail::scope fsc;
    fsc.q = &fq;
    fsc.names.push_back({0, true, true});
    for (const pl_frame::record& r : frame.records)
    {
        range_entry rr;
        rr.t = range_entry::type::values;
        rr.alias = r.name;
        for (size_t i = r.first; r.shaped && i < r.first + r.count; ++i)
        {
            rr.names.push_back(frame.slots[i].name);
            rr.types.push_back(frame.slots[i].type);
        }
        fq.rtable.push_back(std::move(rr));
        fsc.names.push_back({static_cast<uint16_t>(fq.rtable.size() - 1), true, false});
    }
    query q;
    detail::scope sc;
    sc.q = &q;
    sc.outer = &fsc;
    b.m_param_frame = &fsc;
    b.m_param_count = params;
    b.m_rerun_sublinks = volatile_;
    const auto& sel = *static_cast<const ast::select_statement&>(*stmts[0]).select;
    if (!b.expr(*sel.targets[0].value, sc, detail::place::target, out))
        return false;
    if (want ? !b.coerce(out, *want, cast_context::assignment, 0)
             : out->type.oid == types::unknown && !b.coerce(out, {types::text, -1}, cast_context::implicit, 0))
        return false;
    // Its sub-selects read with the caller's rights.
    return b.check_rights(q);
}

const schema_desc* find_schema(const bind_context& cx, std::string_view name)
{
    if (name == "pg_temp")
        return cx.temp_schema.empty() ? nullptr : cx.catalog->schema(cx.temp_schema);
    return cx.catalog->schema(name);
}

bool collation_named(const bind_context& cx, const ast::qname& n, oid& out)
{
    const std::string& name = n.last();
    const auto predefined = [&] {
        if (name == "default")
            return out = 0, true;
        const predefined_collation* p = predefined_collation_named(name);
        if (!p || !collator_of(p->id))
            return false;
        out = p->id;
        return true;
    };
    if (n.parts.size() == 2)
    {
        if (n.parts[0] == "pg_catalog")
            return predefined();
        const schema_desc* sd = cx.catalog ? find_schema(cx, n.parts[0]) : nullptr;
        const collation_desc* c = sd ? cx.catalog->collation(sd->id, name) : nullptr;
        return c && (out = c->id, true);
    }
    if (n.parts.size() != 1)
        return false;
    if (predefined())
        return true;
    if (cx.catalog)
        for (const std::string& p : cx.search_path)
            if (const schema_desc* sd = find_schema(cx, p))
                if (const collation_desc* c = cx.catalog->collation(sd->id, name))
                    return out = c->id, true;
    return false;
}

std::vector<oid> view_references(const relation_desc& v, const bind_context& cx)
{
    std::vector<ast::statement_ptr> stmts;
    ast::parse_error pe;
    std::unique_ptr<query> q;
    bind_error err;
    if (!ast::parse(v.view_sql, stmts, pe) || stmts.size() != 1 || !db::bind(*stmts[0], cx, q, err))
        return {};
    std::set<oid> seen;
    std::vector<oid> out;
    const auto add = [&](oid id) {
        if (seen.insert(id).second)
            out.push_back(id);
    };
    const auto walk = [&](auto& self, const query& x) -> void {
        for (const range_entry& e : x.rtable)
            if (e.view)
                add(e.view->id);
            else if (e.t == range_entry::type::relation && e.rel)
                add(e.rel->id);
            else if (e.sub && e.t != range_entry::type::cte)
                self(self, *e.sub);
        for (const cte_entry& c : x.ctes)
            if (c.q)
                self(self, *c.q);
        for (const query* s : x.sublinks)
            self(self, *s);
        if (x.set_left)
            self(self, *x.set_left);
        if (x.set_right)
            self(self, *x.set_right);
    };
    walk(walk, *q);
    return out;
}

bool other_temp_schema(const bind_context& cx, std::string_view name)
{
    return name.starts_with("pg_temp_") && name != cx.temp_schema;
}

bool bind(const ast::statement& s, const bind_context& cx, std::unique_ptr<query>& out, bind_error& err)
{
    detail::binder b(cx, err);
    bool ok = false;
    switch (s.kind)
    {
    case ast::stmt_kind::select:
        ok = b.select(*static_cast<const ast::select_statement&>(s).select, nullptr, out);
        break;
    case ast::stmt_kind::insert:
        ok = b.insert(static_cast<const ast::insert_statement&>(s), out);
        break;
    case ast::stmt_kind::update:
        ok = b.update(static_cast<const ast::update_statement&>(s), out);
        break;
    case ast::stmt_kind::delete_:
        ok = b.remove(static_cast<const ast::delete_statement&>(s), out);
        break;
    default:
        err.sqlstate = "XX000";
        err.message = "the binder takes SELECT, INSERT, UPDATE and DELETE";
        return false;
    }
    if (ok)
        out->param_types = b.m_params;
    return ok && b.check_rights(*out);
}

}   // namespace socketley::sql::db
