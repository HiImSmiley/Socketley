// The binder's expressions: names to columns, literals typed by their context, operators and functions resolved by
// Postgres' rules, casts, CASE and its kin, IN, BETWEEN, LIKE, quantified comparisons, sublinks, aggregates, windows.
#include <algorithm>
#include <bit>
#include <cstring>
#include <functional>

#include "db_range.h"
#include "db_bind_internal.h"
#include "db_geo.h"
#include "db_pgcatalog.h"
#include "db_plan_internal.h"
#include "db_trigger.h"
#include "db_txn.h"
#include "db_vector.h"

namespace socketley::sql::db
{

namespace bound
{
sublink::sublink() : expr(kind::sublink) {}
sublink::~sublink() = default;

type_ref srf_column_type(const call& c, size_t i)
{
    const type_oid t = c.func->out_columns[i].second;
    if (t == types::anyelement && !c.args.empty())
        if (const type_info* a = type_of(c.args[0]->type.oid); a && a->element)
            return {a->element, -1};
    return {t, -1};
}
}   // namespace bound

namespace detail
{

const char* place_name(place p)
{
    switch (p)
    {
    case place::target: return "SELECT list";
    case place::where: return "WHERE";
    case place::join_on: return "JOIN conditions";
    case place::group_by: return "GROUP BY";
    case place::having: return "HAVING";
    case place::order_by: return "ORDER BY";
    case place::limit: return "LIMIT";
    case place::values: return "VALUES";
    case place::set: return "UPDATE";
    case place::returning: return "RETURNING";
    case place::conflict: return "ON CONFLICT";
    case place::function_args: return "function arguments";
    case place::check: return "check constraints";
    case place::column_default: return "DEFAULT expressions";
    case place::index_expression: return "index expressions";
    case place::index_predicate: return "index predicates";
    case place::generated: return "column generation expressions";
    case place::copy_where: return "COPY FROM WHERE conditions";
    case place::partition_expression: return "partition key expressions";
    }
    return "this place";
}

const char* catalog_place(place p)
{
    switch (p)
    {
    case place::check: return "check constraint";
    case place::column_default: return "DEFAULT expression";
    case place::index_expression: return "index expression";
    case place::index_predicate: return "index predicate";
    case place::generated: return "column generation expression";
    case place::copy_where: return "COPY FROM WHERE condition";
    case place::partition_expression: return "partition key expression";
    default: return nullptr;
    }
}

bool binder::fail(std::string_view sqlstate, std::string message, ast::loc_t loc, std::string hint)
{
    m_err.sqlstate = std::string(sqlstate);
    m_err.message = std::move(message);
    m_err.hint = std::move(hint);
    m_err.position = loc ? loc + 1 : 0;
    return false;
}

ast::loc_t start_of(const ast::expr& e)
{
    // Postgres' exprLocation: a postfix form starts where its argument does.
    using K = ast::expr_kind;
    const ast::expr* arg = nullptr;
    switch (e.kind)
    {
    case K::cast: arg = static_cast<const ast::cast_expr&>(e).arg.get(); break;
    case K::op: arg = static_cast<const ast::op_expr&>(e).left.get(); break;
    case K::between: arg = static_cast<const ast::between_expr&>(e).arg.get(); break;
    case K::like: arg = static_cast<const ast::like_expr&>(e).arg.get(); break;
    case K::subscript: arg = static_cast<const ast::subscript_expr&>(e).arg.get(); break;
    case K::field: arg = static_cast<const ast::field_expr&>(e).arg.get(); break;
    case K::collate: arg = static_cast<const ast::collate_expr&>(e).arg.get(); break;
    case K::at_time_zone: arg = static_cast<const ast::zone_expr&>(e).arg.get(); break;
    default: break;
    }
    return arg ? std::min(e.loc, start_of(*arg)) : e.loc;
}

bool binder::assign(bound::expr_ptr& v, const column_desc& col, ast::loc_t loc)
{
    const type_oid from = v->type.oid;
    // A string literal of an array of a domain is read by the domain's input at once, as Postgres' array_in does, so
    // its failure has the literal's place.
    const bool literal = v->k == bound::kind::constant && from == types::unknown;
    if (coerce(v, col.type, cast_context::assignment, loc))
    {
        const domain_desc* d = literal && col.domain && m_cx.catalog ? m_cx.catalog->domain(col.domain) : nullptr;
        return !d || (d->base.oid == col.type.oid && !d->base_domain) ||
               domain_cast(v, d->id, d->base.oid != col.type.oid, loc, loc + 1);
    }
    if (m_err.sqlstate == "42804")
        m_err.message = "column \"" + col.name + "\" is of type " + format_type(col.type.oid, -1) +
                        " but expression is of type " + format_type(from, -1);
    return false;
}

bool binder::fail_detail(std::string_view sqlstate, std::string message, ast::loc_t loc, std::string detail,
                         std::string hint)
{
    fail(sqlstate, std::move(message), loc, std::move(hint));
    m_err.detail = std::move(detail);
    return false;
}

namespace
{

template <class T, class... A>
std::unique_ptr<T> make(A&&... a)
{
    return std::make_unique<T>(std::forward<A>(a)...);
}

bound::expr_ptr typed_constant(std::string text, type_ref t, ast::loc_t loc, bool null = false)
{
    auto c = make<bound::constant>();
    c->text = std::move(text);
    c->null = null;
    c->type = t;
    c->loc = loc;
    return c;
}

bool is_unknown(const bound::expr& e)
{
    return e.type.oid == types::unknown && (e.k == bound::kind::constant || e.k == bound::kind::param);
}

// An integer literal's type, as Postgres gives it: int4 if it fits, int8 if that does, numeric otherwise.
type_oid integer_type(std::string_view digits)
{
    bool neg = !digits.empty() && digits[0] == '-';
    std::string_view d = neg ? digits.substr(1) : digits;
    while (d.size() > 1 && d[0] == '0')
        d.remove_prefix(1);
    const auto fits = [&](std::string_view max) {
        return d.size() < max.size() || (d.size() == max.size() && d <= max);
    };
    if (fits(neg ? "2147483648" : "2147483647"))
        return types::int4;
    if (fits(neg ? "9223372036854775808" : "9223372036854775807"))
        return types::int8;
    return types::numeric;
}

}   // namespace

bool binder::type_of_name(const ast::type_name& t, type_ref& out, oid* domain, oid* array_domain)
{
    std::string name = t.name.last();
    if (domain)
        *domain = 0;
    if (array_domain)
        *array_domain = 0;
    // An enum or a domain of the catalog, by its schema or the search path.
    const type_info* ti = nullptr;
    type_oid oid = 0;
    if (t.name.parts.size() <= 2)
    {
        const enum_desc* e = nullptr;
        const domain_desc* d = nullptr;
        const relation_desc* rel = nullptr;
        const range_desc* rg = nullptr;
        const base_type_desc* bt = nullptr;
        // A table's, a view's or a composite type's row type has the relation's name (pg_type's row of it); a
        // built-in type's name finds the built-in first, as pg_catalog comes first on the path.
        const bool builtin = t.name.parts.size() == 1 && type_by_name(name);
        const auto look = [&](const schema_desc* sd) {
            if (sd && !(e = m_cx.catalog->enum_type(sd->id, name)) && !(d = m_cx.catalog->domain(sd->id, name)) &&
                !(rg = m_cx.catalog->range_type(sd->id, name)) && !builtin &&
                !(bt = m_cx.catalog->base_type(sd->id, name)))
                if ((rel = m_cx.catalog->relation(sd->id, name)) && !has_row_type(*rel))
                    rel = nullptr;
            return e || d || rel || rg || bt;
        };
        if (t.name.parts.size() == 2)
            look(find_schema(m_cx, t.name.parts[0]));
        else
            for (const std::string& s : m_cx.search_path)
                if (look(m_cx.catalog->schema(s)))
                    break;
        if (e)
            oid = e->id;
        else if (bt)
        {
            if (bt->shell() && !m_shell_types)
                return fail("42809", "type \"" + name + "\" is only a shell", t.loc);
            oid = bt->id;
        }
        else if (rg)
        {
            // Registered again here, as a row type is, so a type made in this transaction reads its values.
            register_range_type(*rg);
            oid = name == rg->name ? rg->id : rg->multi_id;
        }
        else if (rel)
        {
            // Registered again here, so the input of this statement reads the shape this catalog gives it.
            register_row_type(*rel);
            oid = row_type_of(*rel);
        }
        else if (d)
        {
            if (!t.mods.empty())
                return fail("42601", "type modifier is not allowed for type \"" + name + "\"", t.loc);
            out = d->base;
            if (t.array_dims > 0)
            {
                const type_info* el = type_of(out.oid);
                if (!el || !el->array)
                    return fail("42704", "could not find array type for data type " + name, t.loc);
                out.oid = el->array;
                if (array_domain)
                    *array_domain = d->id;
            }
            else if (domain)
                *domain = d->id;
            return true;
        }
    }
    if (!oid)
    {
        ti = type_by_name(name);
        // citext and pgvector's types are their extensions': a database that has not made it knows no such type.
        const bool vector_type = ti && (vec::is_vector_type(ti->oid) || vec::is_vector_type(ti->element));
        if (!ti || (ti->oid == types::citext && !m_cx.catalog->extension("citext")) ||
            (vector_type && !m_cx.catalog->extension("vector")))
            return fail("42704", "type \"" + name + "\" does not exist", t.loc);
        oid = ti->oid;
    }
    out.oid = oid;
    out.typmod = -1;
    if (!t.mods.empty() || !t.interval_fields.empty() || oid == types::bit)
    {
        std::vector<int64_t> mods;
        for (const auto& m : t.mods)
        {
            if (m->kind != ast::expr_kind::constant ||
                static_cast<const ast::constant&>(*m).t != ast::constant::type::integer)
                return fail("42601", "type modifiers must be simple constants or identifiers", m->loc);
            mods.push_back(std::stoll(static_cast<const ast::constant&>(*m).value));
        }
        db_error e;
        out.typmod = typmod_of(oid, mods, t.interval_fields, e);
        if (e)
            return fail(e.sqlstate, e.message, t.loc);
    }
    // int[][] is int[], as Postgres takes it: an array type does not fix its number of dimensions.
    if (t.array_dims > 0)
    {
        const type_info* el = type_of(out.oid);
        if (!el || !el->array)
            return fail("42704", "could not find array type for data type " + name, t.loc);
        out.oid = el->array;
    }
    return true;
}

bool binder::jsonb_key(const ast::expr& x, scope& sc, place p, bound::expr_ptr& out, bool& is_int)
{
    if (!expr(x, sc, p, out))
        return false;
    is_int = !is_unknown(*out) && can_coerce(out->type.oid, types::int4, cast_context::implicit);
    if (is_int)
        return coerce(out, {types::int4, -1}, cast_context::implicit, x.loc) &&
               coerce(out, {types::text, -1}, cast_context::explicit_, x.loc);
    if (!is_unknown(*out) && !can_coerce(out->type.oid, types::text, cast_context::implicit))
        return fail("42804", "subscript type " + format_type(out->type.oid, -1) + " is not supported", x.loc,
                    "jsonb subscript must be coercible to either integer or text.");
    return coerce(out, {types::text, -1}, cast_context::implicit, x.loc);
}

bool binder::call_of(std::string_view name, std::vector<bound::expr_ptr> args, ast::loc_t loc, bound::expr_ptr& out)
{
    std::vector<type_oid> ts;
    for (const auto& a : args)
        ts.push_back(a->type.oid);
    resolved r;
    db_error err;
    if (!resolve_function(name, ts, r, err))
        return fail(err.sqlstate.empty() ? "42883" : err.sqlstate, err.message, loc);
    auto c = make<bound::call>();
    c->func = r.func;
    c->args = std::move(args);
    c->type = r.result;
    c->loc = loc;
    out = std::move(c);
    return true;
}

bool binder::coerce(bound::expr_ptr& e, type_ref to, cast_context ctx, ast::loc_t loc)
{
    if (e->type.oid == to.oid && (to.typmod < 0 || e->type.typmod == to.typmod))
        return true;
    // MySQL writes a DOUBLE of fixed decimals as text with that many: CONCAT(PI()) is '3.141593'.
    if (m_cx.mysql && (e->type.oid == types::float8 || e->type.oid == types::float4) && e->type.typmod >= 0 &&
        e->type.typmod < 31)
        if (const type_info* t = type_of(to.oid); t && t->cat == category::string)
        {
            const int32_t d = e->type.typmod;
            std::vector<bound::expr_ptr> args;
            args.push_back(std::move(e));
            if (args[0]->type.oid == types::float4 && !coerce(args[0], {types::float8, -1}, cast_context::implicit, loc))
                return false;
            args.push_back(typed_constant(std::to_string(d), {types::int4, -1}, loc));
            if (!call_of("socketley_my_fixed_text", std::move(args), loc, e))
                return false;
            if (e->type.oid == to.oid && to.typmod < 0)
                return true;
        }
    // An unknown literal or parameter takes the type it is wanted as.
    if (is_unknown(*e))
    {
        if (e->k == bound::kind::param)
        {
            // A parameter is read as its type alone, as Postgres types it; a typmod is a length coercion on top.
            const type_ref plain{to.oid, -1};
            auto& p = static_cast<bound::param&>(*e);
            if (p.number > 0 && static_cast<size_t>(p.number) <= m_params.size())
                m_params[static_cast<size_t>(p.number) - 1] = plain;
            if (to.typmod >= 0)
            {
                e->type = plain;
                if (!check_field_domains(e, loc, 0))
                    return false;
                return coerce(e, to, ctx, loc);
            }
        }
        if (e->k == bound::kind::constant)
        {
            auto& k = static_cast<bound::constant&>(*e);
            k.explicit_cast = ctx == cast_context::explicit_;
            // A relation's name as regclass is its OID, found now as Postgres' regclassin finds it; its error points at
            // the literal.
            const ast::loc_t at = e->loc ? e->loc : loc;
            if (to.oid == types::regclass && !k.null && !regclass_oid(k.text, at))
                return false;
            if (to.oid == types::regtype && !k.null && !regtype_oid(k.text, at))
                return false;
            if (to.oid == types::regnamespace && !k.null && !regnamespace_oid(k.text, at))
                return false;
            if ((to.oid == types::regrole || to.oid == types::regdatabase) && !k.null &&
                !reg_global_oid(to.oid, k.text, at))
                return false;
            if ((to.oid == types::regrole || to.oid == types::regdatabase) && !k.null && stored)
                return fail("0A000", std::string("constant of the type ") +
                                         (to.oid == types::regrole ? "regrole" : "regdatabase") + " cannot be used here",
                            0);
            if ((to.oid == types::regproc || to.oid == types::regprocedure) && !k.null &&
                !regproc_oid(k.text, to.oid == types::regprocedure, at))
                return false;
            if (const type_info* ti = type_of(to.oid); ti && ti->element && !k.null && !reg_array(k.text, ti->element, e->loc ? e->loc : loc))
                return false;
        }
        e->type = to;
        // A literal's refusal points at it, as record_in's at parse time.
        const bool literal = e->k == bound::kind::constant && e->loc;
        return check_field_domains(e, e->loc ? e->loc : loc, literal ? e->loc + 1 : 0);
    }
    if (e->type.oid == to.oid)
    {
        // Only the typmod differs: a length coercion (varchar(10) from varchar(20), numeric(5,2) from numeric).
        auto c = make<bound::cast>();
        c->type = to;
        c->loc = loc;
        c->explicit_ = ctx == cast_context::explicit_;
        c->arg = std::move(e);
        e = std::move(c);
        return true;
    }
    if (e->k == bound::kind::row)
        if (const type_info* ti = type_of(to.oid); ti && ti->cat == category::composite)
            return row_to_composite(e, to, ctx, loc);
    // A cast CREATE CAST made, where its context reaches; it may stand in for an I/O conversion.
    if (m_cx.catalog && !m_cx.catalog->casts().empty())
        if (const cast_desc* uc = m_cx.catalog->cast(e->type.oid, to.oid);
            uc && (uc->context == 'i' || ctx == cast_context::explicit_ ||
                   (uc->context == 'a' && ctx == cast_context::assignment)))
            return user_cast(e, *uc, to, loc);
    if (!can_coerce(e->type.oid, to.oid, ctx))
    {
        const std::string fn = format_type(e->type.oid, -1), tn = format_type(to.oid, -1);
        if (ctx == cast_context::explicit_)
            return fail("42846", "cannot cast type " + fn + " to " + tn, loc);
        return fail("42804", "expression is of type " + fn + " but " + tn + " is wanted", loc,
                    "You will need to rewrite or cast the expression.");
    }
    auto c = make<bound::cast>();
    c->how = find_cast(e->type.oid, to.oid);
    c->type = to;
    c->loc = loc;
    c->explicit_ = ctx == cast_context::explicit_;
    // A record read through its text form holds its fields to their domains, as record_in's input functions do.
    const bool check = c->how && c->how->how == cast_info::method::io;
    c->arg = std::move(e);
    e = std::move(c);
    return !check || check_field_domains(e, loc);
}

void binder::note_param(const bound::expr& e)
{
    // A parameter typed by the call it is an argument of: that is the statement's parameter type too.
    if (e.k != bound::kind::param)
        return;
    const int n = static_cast<const bound::param&>(e).number;
    if (n > 0 && static_cast<size_t>(n) <= m_params.size() && m_params[static_cast<size_t>(n) - 1].oid == types::unknown)
        m_params[static_cast<size_t>(n) - 1] = e.type;
}

bool binder::populate_domains(const ast::expr* arg, bound::call& c, scope& sc, ast::loc_t loc)
{
    if (!m_cx.catalog)
        return true;
    c.arg_domain = declared_domain(arg, *c.args[0], sc.q);
    if (!reachable_domains(c.arg_domain, c.args[0]->type, c.domains, loc))
        return false;
    if (c.domains.empty())
        c.arg_domain = 0;
    return true;
}

bool binder::check_field_domains(bound::expr_ptr& e, ast::loc_t loc, uint32_t position)
{
    const type_info* ti = type_of(e->type.oid);
    if (!m_cx.catalog || !ti || (ti->cat != category::composite && ti->cat != category::array))
        return true;
    std::vector<std::shared_ptr<const bound::domain_rule>> rules;
    if (!reachable_domains(0, e->type, rules, loc))
        return false;
    if (rules.empty())
        return true;
    auto c = make<bound::cast>();
    c->type = e->type;
    c->loc = loc;
    c->field_domains = std::move(rules);
    c->domain_position = position;
    c->arg = std::move(e);
    e = std::move(c);
    return true;
}

bool binder::reachable_domains(oid top, type_ref root, std::vector<std::shared_ptr<const bound::domain_rule>>& out,
                               ast::loc_t loc)
{
    if (!m_cx.catalog)
        return true;
    std::vector<oid> seen;
    // Each domain the value reaches: its own, its fields', theirs, through arrays and domains over composites.
    const std::function<bool(oid, type_ref)> visit = [&](oid domain, type_ref t) -> bool {
        if (domain && std::find(seen.begin(), seen.end(), domain) == seen.end())
        {
            seen.push_back(domain);
            if (const domain_desc* dd = m_cx.catalog->domain(domain))
            {
                std::shared_ptr<const bound::domain_rule> rule;
                bind_error be;
                if (!domain_rule_of(*dd, m_cx, rule, be))
                    return fail(be.sqlstate, be.message, loc);
                if (rule)
                    out.push_back(std::move(rule));
            }
        }
        const type_info* ti = type_of(t.oid);
        if (ti && ti->cat == category::array)
            return visit(0, type_ref{ti->element, -1});
        const std::shared_ptr<const composite_shape> sh = composite_of(t.oid);
        if (!sh || std::find(seen.begin(), seen.end(), t.oid) != seen.end())
            return true;
        seen.push_back(t.oid);
        for (size_t i = 0; i < sh->types.size(); ++i)
            if (!visit(i < sh->domains.size() ? sh->domains[i] : 0, sh->types[i]))
                return false;
        return true;
    };
    return visit(top, root);
}

bool binder::of_elements(oid d, type_ref t) const
{
    const domain_desc* dd = m_cx.catalog ? m_cx.catalog->domain(d) : nullptr;
    return dd && dd->base.oid != t.oid;
}

bool binder::domain_cast(bound::expr_ptr& e, oid d, bool elements, ast::loc_t loc, uint32_t position)
{
    const domain_desc* dd = m_cx.catalog ? m_cx.catalog->domain(d) : nullptr;
    std::shared_ptr<const bound::domain_rule> rule;
    bind_error be;
    if (!dd)
        return true;
    if (!domain_rule_of(*dd, m_cx, rule, be))
        return fail(be.sqlstate, be.message, loc);
    if (!rule)
        return true;
    auto c = make<bound::cast>();
    c->type = e->type;
    c->loc = loc;
    c->explicit_ = true;
    c->domain = std::move(rule);
    c->domain_elements = elements;
    c->domain_position = position;
    c->arg = std::move(e);
    e = std::move(c);
    return true;
}

oid binder::declared_domain(const ast::expr* a, const bound::expr& b, const query* q)
{
    if (!m_cx.catalog)
        return 0;
    const auto of = [&](oid d, bool array) -> oid {
        const domain_desc* dd = d ? m_cx.catalog->domain(d) : nullptr;
        return !dd ? 0 : array ? dd->array_id : dd->id;
    };
    // A cast to a domain without constraints leaves no node of its own: its name is read from the statement.
    if (a && a->kind == ast::expr_kind::cast)
    {
        type_ref t;
        oid dom = 0, array_dom = 0;
        if (!type_of_name(static_cast<const ast::cast_expr&>(*a).type, t, &dom, &array_dom))
            return 0;
        return dom ? of(dom, false) : of(array_dom, true);
    }
    if (b.k == bound::kind::cast && static_cast<const bound::cast&>(b).domain)
    {
        const auto& c = static_cast<const bound::cast&>(b);
        return of(c.domain->domain, c.domain_elements);
    }
    if (b.k == bound::kind::param)
    {
        const size_t n = static_cast<size_t>(static_cast<const bound::param&>(b).number) - 1;
        return n < m_cx.param_types.size() ? of(m_cx.param_types[n], false) : 0;
    }
    if (b.k != bound::kind::column || !q)
        return 0;
    const auto& c = static_cast<const bound::column&>(b);
    if (c.levels_up != 0 || c.rte >= q->rtable.size() || c.attno == 0)
        return 0;
    const range_entry& r = q->rtable[c.rte];
    // A subquery's or WITH query's column is its output expression's.
    if (r.sub && c.attno <= r.sub->targets.size() && r.sub->targets[c.attno - 1].e)
        return declared_domain(nullptr, *r.sub->targets[c.attno - 1].e, r.sub.get());
    if (r.t != range_entry::type::relation || !r.rel || c.attno > r.rel->columns.size())
        return 0;
    const column_desc& col = r.rel->columns[c.attno - 1];
    const domain_desc* d = col.domain ? m_cx.catalog->domain(col.domain) : nullptr;
    return !d ? 0 : of(d->id, d->base.oid != col.type.oid);
}

bool binder::regtype_oid(std::string& text, ast::loc_t loc)
{
    if (!text.empty() && std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return true;
    // The name through the grammar of a cast, so every spelling a column type takes is read the same way.
    std::vector<ast::statement_ptr> st;
    ast::parse_error pe;
    ast::type_name* tn = nullptr;
    if (ast::parse("SELECT NULL::" + text, st, pe) && st.size() == 1 && st[0]->kind == ast::stmt_kind::select)
    {
        auto& sel = *static_cast<ast::select_statement&>(*st[0]).select;
        if (sel.t == ast::select_stmt::type::simple && sel.targets.size() == 1 &&
            sel.targets[0].value->kind == ast::expr_kind::cast)
            tn = &static_cast<ast::cast_expr&>(*sel.targets[0].value).type;
    }
    if (!tn || tn->setof)
        return fail("42601", "invalid type name \"" + text + "\"", loc);
    // Its errors point at the literal, not into the text parsed here.
    tn->loc = loc;
    type_ref t;
    oid dom = 0, array_dom = 0;
    if (!type_of_name(*tn, t, &dom, &array_dom))
        return false;
    const domain_desc* ad = array_dom ? m_cx.catalog->domain(array_dom) : nullptr;
    text = std::to_string(dom ? dom : ad && ad->array_id ? ad->array_id : t.oid);
    return true;
}

namespace
{

// The domain field `i` of composite type `t` was declared with; 0 for none.
type_oid field_domain(type_oid t, size_t i)
{
    const std::shared_ptr<const composite_shape> sh = composite_of(t);
    return sh && i < sh->domains.size() ? sh->domains[i] : 0;
}

// The query a range entry reads its columns from: a subquery's, or its CTE's.
const query* source_query(const range_entry& r)
{
    if (r.t == range_entry::type::subquery && r.sub)
        return r.sub.get();
    if (r.t == range_entry::type::cte && r.cte_owner && r.cte_index >= 0 &&
        static_cast<size_t>(r.cte_index) < r.cte_owner->ctes.size())
        return r.cte_owner->ctes[static_cast<size_t>(r.cte_index)].q.get();
    return nullptr;
}

}   // namespace

bool binder::record_fields(const bound::column& c, const scope& sc, std::vector<std::pair<std::string, type_ref>>& out)
{
    const scope* s = &sc;
    for (uint16_t up = c.levels_up; up > 0 && s; --up)
        s = s->outer;
    if (!s || !s->q || c.rte >= s->q->rtable.size() || c.attno == 0)
        return false;
    // Down through subqueries and CTEs to the expression that built the record; `levels` holds the query looked
    // into and those around it, which a column of it may reach up to.
    std::vector<const query*> levels;
    for (const scope* x = s; x; x = x->outer)
        levels.push_back(x->q);
    // Into an entry of levels[0]: a LATERAL subquery sees that query as its outer level, any other subquery the one
    // around it, a CTE the one around the query that owns it.
    const auto descend = [&](const range_entry& r) -> const query* {
        const query* sub = source_query(r);
        size_t drop = r.t == range_entry::type::subquery && r.lateral ? 0 : 1;
        if (r.t == range_entry::type::cte)
            for (size_t i = 0; i < levels.size(); ++i)
                if (levels[i] == r.cte_owner)
                {
                    drop = i + 1;
                    break;
                }
        levels.erase(levels.begin(), levels.begin() + static_cast<std::ptrdiff_t>(std::min(drop, levels.size())));
        levels.insert(levels.begin(), sub);
        return sub;
    };
    const query* q = descend(s->q->rtable[c.rte]);
    uint16_t attno = c.attno;
    for (int depth = 0; q && depth < 64; ++depth)
    {
        // A UNION's columns are its first branch's.
        while (q->set_op && q->set_left)
            q = q->set_left.get();
        size_t k = 0, seen = 0;
        for (; k < q->targets.size(); ++k)
            if (!q->targets[k].junk && ++seen == attno)
                break;
        if (k == q->targets.size() || !q->targets[k].e)
            return false;
        const bound::expr* src = q->targets[k].e.get();
        if (src->k == bound::kind::column && src->type.oid == types::record)
        {
            const auto& col = static_cast<const bound::column&>(*src);
            if (col.levels_up >= levels.size() || !levels[col.levels_up] ||
                col.rte >= levels[col.levels_up]->rtable.size())
                return false;
            attno = col.attno;
            levels.erase(levels.begin(), levels.begin() + col.levels_up);
            q = descend(levels.front()->rtable[col.rte]);
            continue;
        }
        if (src->k == bound::kind::row)
        {
            const auto& l = static_cast<const bound::list&>(*src);
            for (size_t i = 0; i < l.args.size(); ++i)
                out.emplace_back(i < l.names.size() ? l.names[i] : "f" + std::to_string(i + 1), l.args[i]->type);
            return true;
        }
        if (src->k == bound::kind::call)
        {
            const auto& f = static_cast<const bound::call&>(*src);
            // A Lua function's OUT arguments name the fields of the record it returns, a set or not.
            if (!f.func || !(f.func->set_returning || f.func->routine) || f.func->out_columns.size() < 2 ||
                f.out_column >= 0)
                return false;
            for (size_t i = 0; i < f.func->out_columns.size(); ++i)
                out.emplace_back(std::string(f.func->out_columns[i].first), bound::srf_column_type(f, i));
            return true;
        }
        return src->type.oid != types::record && composite_fields(src->type.oid, out);
    }
    return false;
}

bool binder::composite_fields(type_oid t, std::vector<std::pair<std::string, type_ref>>& out)
{
    const type_info* ti = type_of(t);
    if (!ti || ti->cat != category::composite)
        return false;
    if (const relation_desc* r = m_cx.catalog ? m_cx.catalog->by_row_type(t) : nullptr; r && row_type_of(*r) == t)
    {
        for (const column_desc& c : r->columns)
            if (!c.dropped)
                out.emplace_back(c.name, c.type);
        return true;
    }
    const std::shared_ptr<const composite_shape> sh = composite_of(t);
    if (!sh)
        return false;
    for (size_t i = 0; i < sh->names.size(); ++i)
        out.emplace_back(sh->names[i], sh->types[i]);
    return true;
}

bool binder::fields_of(const bound::expr& b, const scope& sc, std::vector<std::pair<std::string, type_ref>>& out)
{
    if (b.k == bound::kind::row)
    {
        const auto& l = static_cast<const bound::list&>(b);
        for (size_t i = 0; i < l.args.size(); ++i)
            out.emplace_back(i < l.names.size() ? l.names[i] : "f" + std::to_string(i + 1), l.args[i]->type);
        return true;
    }
    if (b.type.oid != types::record)
        return composite_fields(b.type.oid, out);
    if (b.k == bound::kind::column)
        return record_fields(static_cast<const bound::column&>(b), sc, out);
    // A PL/pgSQL function's call: its OUT parameters.
    if (b.k == bound::kind::sublink && static_cast<const bound::sublink&>(b).sub->routine)
    {
        for (const function_desc::arg& a : static_cast<const bound::sublink&>(b).sub->routine->args)
            if (a.mode == 'o' || a.mode == 'b' || a.mode == 't')
                out.emplace_back(a.name.empty() ? "column" + std::to_string(out.size() + 1) : a.name, a.type);
        return out.size() > 1;
    }
    // A function's call that a sub-select runs: its one column's fields.
    if (b.k == bound::kind::sublink && static_cast<const bound::sublink&>(b).t == bound::sublink::form::scalar)
        for (const target_entry& t : static_cast<const bound::sublink&>(b).sub->targets)
            if (!t.junk && t.e)
                return fields_of(*t.e, sc, out);
    if (b.k == bound::kind::call)
    {
        const auto& c = static_cast<const bound::call&>(b);
        if (c.func && (c.func->set_returning || c.func->routine) && c.func->out_columns.size() > 1 && c.out_column < 0)
        {
            for (size_t i = 0; i < c.func->out_columns.size(); ++i)
                out.emplace_back(std::string(c.func->out_columns[i].first), bound::srf_column_type(c, i));
            return true;
        }
    }
    return false;
}

bool binder::select_field(bound::expr_ptr b, const std::string& name, scope& sc, ast::loc_t loc, bound::expr_ptr& out)
{
    const auto missing = [&] {
        if (b->type.oid == types::record)
            return fail("42703", "could not identify column \"" + name + "\" in record data type", loc);
        return fail("42703", "column \"" + name + "\" not found in data type " + format_type(b->type.oid, -1), loc);
    };
    // (row).f of a row the binder built itself (ROW(...), a whole-row reference) is that field's expression.
    if (b->k == bound::kind::row)
    {
        auto& r = static_cast<bound::list&>(*b);
        for (size_t i = 0; i < r.names.size(); ++i)
            if (r.names[i] == name)
            {
                out = std::move(r.args[i]);
                return true;
            }
        return missing();
    }
    if (b->k == bound::kind::call)
        if (auto& c = static_cast<bound::call&>(*b); c.func && c.func->set_returning && c.func->out_columns.size() > 1 &&
                                                      c.out_column < 0 && b->type.oid == types::record)
        {
            // A column of a set-returning function's rows, each call running in step as Postgres' ProjectSet.
            for (size_t i = 0; i < c.func->out_columns.size(); ++i)
                if (c.func->out_columns[i].first == name)
                {
                    c.out_column = static_cast<int>(i);
                    c.type = bound::srf_column_type(c, i);
                    out = std::move(b);
                    return true;
                }
            return missing();
        }
    std::vector<std::pair<std::string, type_ref>> fields;
    if (!fields_of(*b, sc, fields))
    {
        if (b->type.oid == types::record)
            return missing();
        return fail("42809", "column notation ." + name + " applied to type " + format_type(b->type.oid, -1) +
                                 ", which is not a composite type", loc);
    }
    for (size_t i = 0; i < fields.size(); ++i)
        if (fields[i].first == name)
        {
            auto x = make<bound::field>();
            x->type = fields[i].second;
            x->attno = static_cast<uint16_t>(i);
            x->name = name;
            x->loc = loc;
            x->base = std::move(b);
            out = std::move(x);
            return true;
        }
    return missing();
}

bool binder::row_to_composite(bound::expr_ptr& e, type_ref to, cast_context ctx, ast::loc_t loc)
{
    // coerce_record_to_complex: the row's fields by place, each cast to the attribute's type.
    std::vector<std::pair<std::string, type_ref>> fields;
    if (!composite_fields(to.oid, fields))
        return fail("42704", "type with OID " + std::to_string(to.oid) + " does not exist", loc);
    auto& r = static_cast<bound::list&>(*e);
    const std::string from = format_type(e->type.oid, -1), tn = format_type(to.oid, -1);
    if (r.args.size() != fields.size())
        return fail_detail("42846", "cannot cast type " + from + " to " + tn, loc,
                           r.args.size() > fields.size() ? "Input has too many columns." : "Input has too few columns.");
    for (size_t i = 0; i < fields.size(); ++i)
    {
        // A literal the row made text for want of a type takes the attribute's, as it would have unresolved.
        if (r.args[i]->k == bound::kind::constant && static_cast<bound::constant&>(*r.args[i]).from_unknown)
            r.args[i]->type = {types::unknown, -1};
        const type_oid was = r.args[i]->type.oid;
        if (!coerce(r.args[i], fields[i].second, ctx, loc))
        {
            if (m_err.sqlstate != "42846" && m_err.sqlstate != "42804")
                return false;
            m_err = {};
            return fail_detail("42846", "cannot cast type " + from + " to " + tn, loc,
                               "Cannot cast type " + format_type(was, -1) + " to " +
                                   format_type(fields[i].second.oid, fields[i].second.typmod) + " in column " +
                                   std::to_string(i + 1) + ".");
        }
        if (const type_oid d = field_domain(to.oid, i); d && !domain_cast(r.args[i], d, of_elements(d, fields[i].second), loc))
            return false;
        if (i < r.names.size())
            r.names[i] = fields[i].first;
        else
            r.names.push_back(fields[i].first);
    }
    r.type = {to.oid, -1};
    return true;
}

bool binder::assign_field(bound::expr_ptr base, type_ref t, const std::vector<std::string>& path, size_t i,
                          bound::expr_ptr v, const std::string& column, ast::loc_t loc, bound::expr_ptr& out)
{
    std::vector<std::pair<std::string, type_ref>> fields;
    if (!composite_fields(t.oid, fields))
        return fail("42804", "cannot assign to field \"" + path[i] + "\" of column \"" + column + "\" because its type " +
                                 format_type(t.oid, -1) + " is not a composite type", loc);
    size_t at = fields.size();
    for (size_t j = 0; j < fields.size() && at == fields.size(); ++j)
        if (fields[j].first == path[i])
            at = j;
    if (at == fields.size())
        return fail("42703", "cannot assign to field \"" + path[i] + "\" of column \"" + column +
                                 "\" because there is no such column in data type " + format_type(t.oid, -1), loc);
    // Each other field is the base's own, read from a copy of it.
    const auto field_of = [&](size_t j) -> bound::expr_ptr {
        if (base->k == bound::kind::row)
            return clone_shifted(*static_cast<const bound::list&>(*base).args[j], 0);
        auto x = make<bound::field>();
        x->type = fields[j].second;
        x->attno = static_cast<uint16_t>(j);
        x->name = fields[j].first;
        x->loc = loc;
        x->base = clone_shifted(*base, 0);
        return x;
    };
    auto r = make<bound::list>(bound::kind::row);
    r->loc = loc;
    for (size_t j = 0; j < fields.size(); ++j)
    {
        r->names.push_back(fields[j].first);
        if (j != at)
        {
            r->args.push_back(field_of(j));
            continue;
        }
        bound::expr_ptr x;
        if (i + 1 < path.size())
        {
            if (!assign_field(field_of(j), fields[j].second, path, i + 1, std::move(v), column, loc, x))
                return false;
        }
        else
        {
            const type_oid from = v->type.oid;
            x = std::move(v);
            if (!coerce(x, fields[j].second, cast_context::assignment, loc))
            {
                if (m_err.sqlstate != "42804" && m_err.sqlstate != "42846")
                    return false;
                m_err = {};
                fail("42804", "subfield \"" + fields[j].first + "\" is of type " + format_type(fields[j].second.oid, -1) +
                                  " but expression is of type " + format_type(from, -1), loc);
                m_err.hint = "You will need to rewrite or cast the expression.";
                return false;
            }
            if (const type_oid d = field_domain(t.oid, j); d && !domain_cast(x, d, of_elements(d, fields[j].second), loc))
                return false;
        }
        r->args.push_back(std::move(x));
    }
    r->type = {t.oid, -1};
    out = std::move(r);
    return true;
}

bool binder::regproc_oid(std::string& text, bool signature, ast::loc_t loc)
{
    if (!text.empty() && std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return true;
    if (text == "-")
    {
        text = "0";
        return true;
    }
    std::string flat;
    for (const char c : text)
        if (c != ' ')
            flat += c;
    // Every built-in lives in pg_catalog, so a name qualified so is that function (pgjdbc's 'pg_catalog.array_in').
    if (flat.starts_with("pg_catalog."))
        flat.erase(0, 11);
    if (const uint32_t io = io_proc_named(flat))
    {
        text = std::to_string(io);
        return true;
    }
    // A function of a user's by its name, or with "()" by its empty signature.
    if (m_cx.catalog)
    {
        const size_t open = text.find('(');
        const std::string args = open == std::string::npos ? std::string() : flat.substr(flat.find('('));
        std::vector<type_oid> none;
        int matches = 0;
        if (const function_desc* f = find_function(*m_cx.catalog, m_cx.search_path, name_parts(text.substr(0, open)),
                                                   args == "()" ? &none : nullptr, matches);
            f && (open != std::string::npos || matches == 1) && (!signature || args == "()"))
        {
            text = std::to_string(f->id);
            return true;
        }
    }
    const std::string name = flat.substr(0, flat.find('('));
    // A built-in function by its signature (regprocedure's 'lower(text)'), each argument a type as regtype reads it.
    if (const size_t open = text.find('('); open != std::string::npos)
    {
        const size_t close = text.rfind(')');
        if (close == std::string::npos || close < open)
            return fail("22P02", "expected a right parenthesis", loc);
        std::vector<type_oid> want;
        std::string_view rest = std::string_view(text).substr(open + 1, close - open - 1);
        while (rest.find_first_not_of(" \t\n") != std::string_view::npos)
        {
            const size_t comma = rest.find(',');
            std::string arg(rest.substr(0, comma));
            arg.erase(0, arg.find_first_not_of(" \t\n"));
            arg.erase(arg.find_last_not_of(" \t\n") + 1);
            if (!regtype_oid(arg, loc))
                return false;
            want.push_back(static_cast<type_oid>(std::strtoul(arg.c_str(), nullptr, 10)));
            rest = comma == std::string_view::npos ? std::string_view() : rest.substr(comma + 1);
        }
        for (const func_info& f : functions())
            if (f.name == name && f.oid && f.args == want)
            {
                text = std::to_string(f.oid);
                return true;
            }
        return fail("42883", "function \"" + text + "\" does not exist", loc);
    }
    // A built-in function by its name alone, when one function has it.
    uint32_t found = 0;
    size_t count = 0;
    for (const func_info& f : functions())
        if (f.name == name && f.oid)
            found = f.oid, ++count;
    if (count == 1 && !signature)
    {
        text = std::to_string(found);
        return true;
    }
    if (count > 1 && !signature)
        return fail("42725", "more than one function named \"" + text + "\"", loc);
    return fail("42883", "function \"" + text + "\" does not exist", loc);
}

bool binder::routine_miss(const ast::func_call& f, std::string message, size_t nargs, bool proc, bool not_unique)
{
    const std::string what = proc ? "procedure" : "function";
    if (not_unique)
        return fail_detail("42725", std::move(message), f.loc, "Could not choose a best candidate " + what + ".",
                           "You might need to add explicit type casts.");
    // func_lookup_failure_details: is the name there, in the path, for this many arguments, with these names?
    const std::string& name = f.name.parts.back();
    const bool qualified = f.name.parts.size() > 1;
    bool exists = false, visible = false, count = false, names = f.arg_names.empty();
    if (!qualified || f.name.parts[0] == "pg_catalog")
        for (const func_info& b : functions())
            if (b.name == name)
            {
                exists = visible = true;
                count = count || (b.variadic ? nargs >= b.args.size() : nargs == b.args.size());
                names = true;
            }
    if (m_cx.catalog)
        for (const function_desc& u : m_cx.catalog->functions())
        {
            if (u.name != name)
                continue;
            exists = true;
            const schema_desc* s = m_cx.catalog->schema(u.schema);
            const bool here = s && (qualified ? s->name == f.name.parts[0]
                                              : std::find(m_cx.search_path.begin(), m_cx.search_path.end(), s->name) !=
                                                    m_cx.search_path.end());
            if (!here)
                continue;
            visible = true;
            size_t inputs = 0, required = 0;
            bool variadic = false;
            for (const function_desc::arg& a : u.args)
                if (a.mode == 'i' || a.mode == 'b' || a.mode == 'v')
                {
                    ++inputs;
                    required += !a.default_sql;
                    variadic = variadic || a.mode == 'v';
                }
            if (variadic ? nargs >= inputs : nargs >= required && nargs <= inputs)
                count = true;
            bool all = true;
            for (const std::string& n : f.arg_names)
                all = all && (n.empty() || std::any_of(u.args.begin(), u.args.end(),
                                                       [&](const function_desc::arg& a) { return a.name == n; }));
            names = names || all;
        }
    std::string detail, hint;
    if (!visible)
        detail = qualified ? ""
                 : !exists ? "There is no " + what + " of that name."
                           : "A " + what + " of that name exists, but it is not in the search_path.";
    else if (!count)
        detail = "No " + what + " of that name accepts the given number of arguments.";
    else if (!names)
        detail = "No " + what + " of that name accepts the given argument names.";
    else
    {
        detail = "No " + what + " of that name accepts the given argument types.";
        hint = "You might need to add explicit type casts.";
    }
    return fail_detail("42883", std::move(message), f.loc, std::move(detail), std::move(hint));
}

bool binder::regnamespace_oid(std::string& text, ast::loc_t loc)
{
    if (!text.empty() && std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return true;
    // One identifier: quoted as written, else folded to lower case.
    std::string name;
    if (text.size() >= 2 && text.front() == '"' && text.back() == '"')
        for (size_t i = 1; i + 1 < text.size(); ++i)
            name += text[i] == '"' && text[i + 1] == '"' ? text[i++] : text[i];
    else
        for (const char c : text)
            name += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    const schema_desc* s = find_schema(m_cx, name);
    if (!s)
        return fail("3F000", "schema \"" + name + "\" does not exist", loc);
    text = std::to_string(s->id);
    return true;
}

bool binder::reg_global_oid(type_oid t, std::string& text, ast::loc_t loc)
{
    if (!text.empty() && std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return true;
    if (text == "-")
        return text = "0", true;
    const size_t a = text.find_first_not_of(" \t\n"), b = text.find_last_not_of(" \t\n");
    const std::string_view word = a == std::string::npos ? std::string_view() : std::string_view(text).substr(a, b - a + 1);
    const std::vector<std::string> parts = name_parts(word);
    const bool spaced = !word.starts_with('"') && word.find_first_of(" \t\n") != std::string_view::npos;
    if (parts.size() != 1 || parts[0].empty() || spaced)
        return fail("42602", "invalid name syntax", loc);
    reg_globals g;
    g.global = m_cx.global.get();
    g.accounts = m_cx.accounts.get();
    g.database = m_cx.database_name;
    const std::optional<oid> id = m_cx.catalog ? reg_in(t, *m_cx.catalog, g, parts[0]) : std::nullopt;
    if (!id)
        return t == types::regrole ? fail("42704", "role \"" + parts[0] + "\" does not exist", loc)
                                   : fail("3D000", "database \"" + parts[0] + "\" does not exist", loc);
    text = std::to_string(*id);
    return true;
}

// A one-dimensional array literal of a reg type: each element's name made its OID, as the element's in function
// reads it when array_in calls it.
bool binder::reg_array(std::string& text, type_oid element, ast::loc_t loc)
{
    if (element != types::regclass && element != types::regtype && element != types::regnamespace &&
        element != types::regproc && element != types::regprocedure && element != types::regrole &&
        element != types::regdatabase)
        return true;
    const size_t a = text.find_first_not_of(" \t\n"), b = text.find_last_not_of(" \t\n");
    if (a == std::string::npos || text[a] != '{' || text[b] != '}' || b == a + 1)
        return true;
    // The elements as array_in splits them; anything it would refuse is left for it to refuse.
    std::vector<std::pair<std::string, bool>> items(1);
    bool quoted = false;
    for (size_t i = a + 1; i < b; ++i)
    {
        const char c = text[i];
        if (c == '\\' && i + 1 < b)
            items.back().first += text[++i];
        else if (c == '"')
        {
            quoted = !quoted;
            items.back().second = true;
        }
        else if (c == ',' && !quoted)
            items.emplace_back();
        else if (c == '{' && !quoted)
            return true;
        else if (quoted || (c != ' ' && c != '\t' && c != '\n'))
            items.back().first += c;
    }
    std::string out = "{";
    for (auto& [item, was_quoted] : items)
    {
        if (out.size() > 1)
            out += ',';
        if (!was_quoted && item.empty())
            return true;
        if (!was_quoted && (item == "NULL" || item == "null"))
        {
            out += "NULL";
            continue;
        }
        const bool ok = element == types::regclass       ? regclass_oid(item, loc)
                        : element == types::regtype      ? regtype_oid(item, loc)
                        : element == types::regnamespace ? regnamespace_oid(item, loc)
                        : element == types::regrole || element == types::regdatabase
                            ? reg_global_oid(element, item, loc)
                            : regproc_oid(item, element == types::regprocedure, loc);
        if (!ok)
            return false;
        out += item;
    }
    text = out + "}";
    return true;
}

// MySQL's AUTO_INCREMENT column given a value: socketley_my_auto over its identity's sequence (an UPDATE's raise_only
// keeps 0 and NULL as they are).
bool binder::my_auto_increment(bound::expr_ptr& e, const column_desc& col, ast::loc_t loc, bool raise_only)
{
    // The sequence as the identity's default names it: nextval('name'::regclass).
    const std::string_view d = col.default_sql ? std::string_view(*col.default_sql) : std::string_view();
    const size_t a = d.find('\''), b = d.rfind('\'');
    if (a == std::string_view::npos || b <= a)
        return true;
    std::string seq;
    for (size_t i = a + 1; i < b; ++i)
    {
        if (d[i] == '\'' && i + 1 < b && d[i + 1] == '\'')
            ++i;
        seq += d[i];
    }
    if (!regclass_oid(seq, loc))
        return false;
    auto c = make<bound::constant>();
    c->type = {types::regclass, -1};
    c->text = std::move(seq);
    c->loc = loc;
    if (!coerce(e, {types::int8, -1}, cast_context::assignment, loc))
        return false;
    std::vector<bound::expr_ptr> args;
    args.push_back(std::move(e));
    args.push_back(std::move(c));
    if (!call_of(raise_only ? "socketley_my_auto_raise" : "socketley_my_auto", std::move(args), loc, e))
        return false;
    return coerce(e, col.type, cast_context::assignment, loc);
}

bool binder::regclass_oid(std::string& text, ast::loc_t loc)
{
    if (!text.empty() && std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return true;
    // The name as an identifier list: dots apart outside quotes, unquoted parts folded to lower case.
    std::vector<std::string> parts(1);
    bool quoted = false;
    for (size_t i = 0; i < text.size(); ++i)
    {
        const char c = text[i];
        if (c == '"')
        {
            if (quoted && i + 1 < text.size() && text[i + 1] == '"')
            {
                parts.back() += '"';
                ++i;
            }
            else
                quoted = !quoted;
        }
        else if (c == '.' && !quoted)
            parts.emplace_back();
        else
            parts.back() += quoted ? c : static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    const relation_desc* r = nullptr;
    std::shared_ptr<const relation_desc> sys;
    if (parts.size() == 1 || (parts.size() == 2 && (parts[0] == "pg_catalog" || parts[0] == "information_schema")))
        sys = system_relation(parts.size() == 2 && parts[0] == "information_schema" ? information_schema_namespace
                                                                                    : pg_catalog_namespace,
                              parts.back());
    if (sys)
        r = sys.get();
    else if (parts.size() == 1)
        r = m_cx.catalog->resolve(parts[0], m_cx.search_path);
    else if (parts.size() == 2)
    {
        if (const schema_desc* s = find_schema(m_cx, parts[0]))
            r = m_cx.catalog->relation(s->id, parts[1]);
    }
    if (r)
    {
        text = std::to_string(r->id);
        return true;
    }
    // An index is a pg_class entry too: found in the first schema of the path that holds its name, or the one named.
    std::vector<oid> schemas;
    if (parts.size() == 2)
    {
        if (const schema_desc* s = find_schema(m_cx, parts[0]))
            schemas.push_back(s->id);
    }
    else if (parts.size() == 1)
        for (const std::string& p : m_cx.search_path)
            if (const schema_desc* s = m_cx.catalog->schema(p))
                schemas.push_back(s->id);
    for (const oid s : schemas)
        for (const auto& rel : m_cx.catalog->relations())
            if (rel->schema == s)
                for (const index_desc& x : rel->indexes)
                    if (x.name == parts.back())
                    {
                        text = std::to_string(x.id);
                        return true;
                    }
    return fail("42P01", "relation \"" + text + "\" does not exist", loc);
}

bool binder::boolean(bound::expr_ptr& e, const char* what, ast::loc_t loc)
{
    if (e->type.oid == types::bool_)
        return true;
    if (is_unknown(*e))
        return coerce(e, {types::bool_, -1}, cast_context::implicit, loc);
    const type_info* t = type_of(e->type.oid);
    // MySQL reads a number as true when it is not 0, and a string as the number it begins with.
    if (m_cx.mysql && t && (t->cat == category::numeric || t->cat == category::string))
    {
        auto zero = make<bound::constant>();
        zero->type = {types::int4, -1};
        zero->text = "0";
        zero->loc = loc;
        bound::expr_ptr out;
        if (!op("<>", std::move(e), std::move(zero), loc, out))
            return false;
        e = std::move(out);
        return e->type.oid == types::bool_ || boolean(e, what, loc);
    }
    return fail("42804", std::string("argument of ") + what + " must be type boolean, not type " +
                             (t ? std::string(t->name) : std::to_string(e->type.oid)), loc);
}

bool binder::unify(std::vector<bound::expr*> es, std::vector<bound::expr_ptr*> slots, type_ref& out, const char* what,
                   ast::loc_t loc)
{
    // MySQL's truth values are the numbers 0 and 1 beside a number: COALESCE(v = 'q', 0) is an INT.
    if (m_cx.mysql)
    {
        bool truth = false, number = false;
        for (const bound::expr* e : es)
            if (e && !is_unknown(*e))
            {
                const type_info* t = type_of(e->type.oid);
                truth = truth || e->type.oid == types::bool_;
                number = number || (t && t->cat == category::numeric);
            }
        if (truth && number)
            for (bound::expr_ptr* s : slots)
                if (s && *s && (*s)->type.oid == types::bool_)
                {
                    bound::expr* was = s->get();
                    if (!coerce(*s, {types::int4, -1}, cast_context::explicit_, (*s)->loc ? (*s)->loc : loc))
                        return false;
                    std::replace(es.begin(), es.end(), was, s->get());
                }
    }
    // Postgres' select_common_type: the first known type, then any later one the others go to implicitly; all unknown
    // is text.
    type_ref pick{types::unknown, -1};
    for (const bound::expr* e : es)
    {
        if (!e || is_unknown(*e))
            continue;
        if (pick.oid == types::unknown)
        {
            pick = e->type;
            continue;
        }
        if (e->type.oid == pick.oid)
        {
            if (e->type.typmod != pick.typmod)
                pick.typmod = -1;
            continue;
        }
        const type_info* a = type_of(pick.oid);
        const type_info* b = type_of(e->type.oid);
        if (a && b && a->cat != b->cat)
            return fail("42804", std::string(what) + " types " + format_type(pick.oid, -1) + " and " +
                                     format_type(e->type.oid, -1) + " cannot be matched", e->loc ? e->loc : loc);
        if (can_coerce(pick.oid, e->type.oid, cast_context::implicit) &&
            !(a && a->preferred && !can_coerce(e->type.oid, pick.oid, cast_context::implicit)))
        {
            if (!can_coerce(e->type.oid, pick.oid, cast_context::implicit) || (b && b->preferred))
                pick = e->type;
        }
        else if (!can_coerce(e->type.oid, pick.oid, cast_context::implicit))
            return fail("42804", std::string(what) + " types " + format_type(pick.oid, -1) + " and " +
                                     format_type(e->type.oid, -1) + " cannot be matched", e->loc ? e->loc : loc);
    }
    if (pick.oid == types::unknown)
        pick = literal_text();
    // Each to the common type without a typmod, as coerce_to_common_type: 'nonexistent' IN a varchar(10) is no error.
    for (bound::expr_ptr* s : slots)
        if (s && *s && !coerce(*s, type_ref{pick.oid, -1}, cast_context::implicit, (*s)->loc))
            return false;
    out = pick;
    return true;
}

const func_info* binder::ordering(type_oid t, std::string_view op_name, ast::loc_t loc)
{
    resolved r;
    db_error e;
    // A base type sorts by compare(), which its btree class's FUNCTION 1 or 99 serves: bytea's order only says it has one.
    if (op_name.empty())
        if (const auto h = base_type_of(t); h && (h->cmp || h->sortkey) && resolve_operator("<", types::bytea, types::bytea, r, e))
            return r.func;
    // box's < and = compare areas, in no btree class: it has no order, as in Postgres.
    if ((op_name.empty() && t == types::box) || !resolve_operator(op_name.empty() ? "<" : op_name, t, t, r, e))
    {
        const type_info* ti = type_of(t);
        fail("42883", "could not identify an ordering operator for type " + (ti ? std::string(ti->name) : "?"), loc,
             "Use an explicit ordering operator or modify the query.");
        return nullptr;
    }
    return r.func;
}

const func_info* binder::equality(type_oid t, ast::loc_t loc)
{
    resolved r;
    db_error e;
    if (t == types::box || !resolve_operator("=", t, t, r, e))
    {
        const type_info* ti = type_of(t);
        fail("42883", "could not identify an equality operator for type " + (ti ? std::string(ti->name) : "?"), loc);
        return nullptr;
    }
    return r.func;
}

bound::expr_ptr binder::column_of(const query& q, uint16_t rte, uint16_t attno, uint16_t levels_up, ast::loc_t loc)
{
    const range_entry& r = q.rtable[rte];
    if (r.t == range_entry::type::join)
    {
        // A join's column is one of its sides', or for a merged column of a FULL join the first of them not NULL.
        const auto [la, ra] = r.join_from[attno - 1];
        if (la && ra && r.jt == range_entry::join_type::full)
        {
            auto c = make<bound::list>(bound::kind::coalesce);
            c->args.push_back(column_of(q, r.left, la, levels_up, loc));
            c->args.push_back(column_of(q, r.right, ra, levels_up, loc));
            c->type = r.types[attno - 1];
            c->loc = loc;
            return c;
        }
        if (la && r.jt != range_entry::join_type::right)
            return column_of(q, r.left, la, levels_up, loc);
        if (ra)
            return column_of(q, r.right, ra, levels_up, loc);
        return column_of(q, r.left, la, levels_up, loc);
    }
    auto c = make<bound::column>();
    c->rte = rte;
    c->attno = attno;
    c->levels_up = levels_up;
    c->type = r.types[attno - 1];
    c->loc = loc;
    return c;
}

// A copy of a target view's column expression, its columns moved `up` levels out; null where it holds what has no
// copy (a sub-select, an aggregate), which the view's check has refused before.
bound::expr_ptr clone_shifted(const bound::expr& e, uint16_t up, bool aggregates)
{
    using K = bound::kind;
    const auto c = [up, aggregates](const bound::expr_ptr& x) -> bound::expr_ptr {
        return x ? clone_shifted(*x, up, aggregates) : nullptr;
    };
    const auto all = [&](const std::vector<bound::expr_ptr>& from, std::vector<bound::expr_ptr>& to) {
        for (const auto& x : from)
            if (!(to.emplace_back(c(x))))
                return false;
        return true;
    };
    bound::expr_ptr out;
    bool ok = true;
    switch (e.k)
    {
    case K::column:
    {
        const auto& f = static_cast<const bound::column&>(e);
        auto n = std::make_unique<bound::column>();
        n->rte = f.rte, n->attno = f.attno, n->levels_up = static_cast<uint16_t>(f.levels_up + up);
        out = std::move(n);
        break;
    }
    case K::constant:
    {
        const auto& f = static_cast<const bound::constant&>(e);
        auto n = std::make_unique<bound::constant>();
        n->null = f.null, n->text = f.text, n->explicit_cast = f.explicit_cast, n->from_unknown = f.from_unknown;
        out = std::move(n);
        break;
    }
    case K::param:
    {
        auto n = std::make_unique<bound::param>();
        n->number = static_cast<const bound::param&>(e).number;
        out = std::move(n);
        break;
    }
    case K::call:
    {
        const auto& f = static_cast<const bound::call&>(e);
        auto n = std::make_unique<bound::call>();
        n->func = f.func, n->op = f.op, n->user_op = f.user_op, n->variadic_array = f.variadic_array, n->out_column = f.out_column;
        ok = all(f.args, n->args);
        out = std::move(n);
        break;
    }
    case K::cast:
    {
        const auto& f = static_cast<const bound::cast&>(e);
        auto n = std::make_unique<bound::cast>();
        n->how = f.how, n->explicit_ = f.explicit_, n->bytewise = f.bytewise, n->arg = c(f.arg);
        n->domain = f.domain, n->domain_elements = f.domain_elements, n->domain_position = f.domain_position;
        ok = n->arg != nullptr;
        out = std::move(n);
        break;
    }
    case K::and_: case K::or_: case K::not_: case K::coalesce: case K::nullif: case K::greatest: case K::least:
    case K::array: case K::row: case K::grouping:
    {
        const auto& f = static_cast<const bound::list&>(e);
        auto n = std::make_unique<bound::list>(e.k);
        n->names = f.names;
        n->levels_up = f.levels_up, n->outer_id = f.outer_id;
        ok = all(f.args, n->args);
        out = std::move(n);
        break;
    }
    case K::case_:
    {
        const auto& f = static_cast<const bound::case_&>(e);
        auto n = std::make_unique<bound::case_>();
        for (const auto& [w, t] : f.whens)
        {
            n->whens.emplace_back(c(w), c(t));
            ok = ok && n->whens.back().first && n->whens.back().second;
        }
        n->otherwise = c(f.otherwise);
        ok = ok && (n->otherwise || !f.otherwise);
        out = std::move(n);
        break;
    }
    case K::null_test: case K::bool_test: case K::distinct:
    {
        const auto& f = static_cast<const bound::test&>(e);
        auto n = std::make_unique<bound::test>(e.k);
        n->arg = c(f.arg), n->other = c(f.other), n->cmp = f.cmp, n->negated = f.negated, n->w = f.w;
        ok = (n->arg || !f.arg) && (n->other || !f.other);
        out = std::move(n);
        break;
    }
    case K::in_list: case K::any_all:
    {
        const auto& f = static_cast<const bound::quantified&>(e);
        auto n = std::make_unique<bound::quantified>(e.k);
        n->left = c(f.left), n->array = c(f.array), n->cmp = f.cmp, n->all = f.all, n->op = f.op;
        ok = all(f.items, n->items) && (n->left || !f.left) && (n->array || !f.array);
        out = std::move(n);
        break;
    }
    case K::subscript:
    {
        const auto& f = static_cast<const bound::subscript&>(e);
        auto n = std::make_unique<bound::subscript>();
        n->base = c(f.base), n->slices = f.slices;
        ok = n->base != nullptr;
        for (const auto& [lo, hi] : f.ranges)
        {
            n->ranges.emplace_back(c(lo), c(hi));
            ok = ok && (n->ranges.back().first || !lo) && (n->ranges.back().second || !hi);
        }
        out = std::move(n);
        break;
    }
    case K::field:
    {
        const auto& f = static_cast<const bound::field&>(e);
        auto n = std::make_unique<bound::field>();
        n->base = c(f.base), n->attno = f.attno, n->name = f.name;
        ok = n->base != nullptr;
        out = std::move(n);
        break;
    }
    case K::aggregate:
    {
        if (!aggregates)
            return nullptr;
        const auto& f = static_cast<const bound::aggregate&>(e);
        auto n = std::make_unique<bound::aggregate>();
        n->func = f.func, n->star = f.star, n->distinct = f.distinct, n->index = f.index;
        n->levels_up = f.levels_up, n->outer_id = f.outer_id;
        n->order_nulls_first = f.order_nulls_first;
        ok = all(f.args, n->args);
        n->filter = c(f.filter);
        ok = ok && (n->filter || !f.filter);
        for (const auto& [x, desc] : f.order)
        {
            n->order.emplace_back(c(x), desc);
            ok = ok && n->order.back().first;
        }
        out = std::move(n);
        break;
    }
    case K::sublink: case K::window: case K::default_:
        return nullptr;
    }
    if (!ok || !out)
        return nullptr;
    out->type = e.type;
    out->explicit_coll = e.explicit_coll;
    out->coll_loc = e.coll_loc;
    return out;
}

bound::expr_ptr binder::visible_column(query& q, uint16_t rte, uint16_t attno, uint16_t levels_up, ast::loc_t loc)
{
    range_entry& r = q.rtable[rte];
    if (!r.through_view)
        return column_of(q, rte, attno, levels_up, loc);
    bound::expr_ptr e = clone_shifted(*r.view_exprs[attno - 1], levels_up);
    const ast::expr* src = attno <= r.view_sources.size() ? r.view_sources[attno - 1] : nullptr;
    if (!e && levels_up == 0 && src)
    {
        // A sub-select has no copy: the view's expression is bound again over the table's row, under its FROM name.
        std::shared_ptr<const relation_desc> view = std::move(r.through_view);
        std::string alias = std::exchange(r.alias, r.view_from_alias);
        scope inner;
        inner.q = &q;
        inner.names.push_back({rte, true, true});
        ++view_depth;
        const bool ok = expr(*src, inner, place::target, e);
        --view_depth;
        q.rtable[rte].through_view = std::move(view);
        q.rtable[rte].alias = std::move(alias);
        if (!ok)
            e.reset();
    }
    if (e)
        e->loc = loc;
    return e;
}

bool binder::column_ref(const ast::column_ref& c, scope& sc, place p, bound::expr_ptr& out)
{
    const std::vector<std::string>& f = c.fields;
    if (p == place::column_default)
        return fail("0A000", "cannot use column reference in DEFAULT expression", c.loc);
    if (f.size() == 2 && f.back() == "*")
        return whole_row(sc, f[0], c.loc, out) || (m_cx.frame && frame_ref("", f[0], c.loc, out))
                   ? true
                   : fail("42601", "\"*\" is not allowed here", c.loc);
    if (f.empty() || f.back() == "*")
        return fail("42601", "\"*\" is not allowed here", c.loc);
    if (f.size() > 3)
        return fail("42601", "improper qualified name (too many dotted names)", c.loc);
    const std::string col = f.back();
    const std::string rel = f.size() >= 2 ? f[f.size() - 2] : std::string();
    uint16_t level = 0;
    for (scope* s = &sc; s; s = s->outer, ++level)
    {
        int found_rte = -1, found_att = -1;
        if (!rel.empty())
        {
            int named = -1;
            for (const visible& v : s->names)
                if (v.by_alias && s->q->rtable[v.rte].alias == rel)
                {
                    if (named >= 0 && named != v.rte)
                        return fail("42P09", "table reference \"" + rel + "\" is ambiguous", c.loc);
                    named = v.rte;
                }
        }
        for (const visible& v : s->names)
        {
            const range_entry& r = s->q->rtable[v.rte];
            if (!rel.empty())
            {
                if (!v.by_alias || r.alias != rel)
                    continue;
            }
            else if (!v.by_columns)
                continue;
            const std::vector<std::string>& names = visible_names(r);
            for (size_t i = 0; i < names.size(); ++i)
                if (names[i] == col || (m_cx.mysql && fold_equal(names[i], col)))
                {
                    if (found_rte >= 0 && !(found_rte == v.rte && found_att == static_cast<int>(i)))
                        return fail("42702", "column reference \"" + col + "\" is ambiguous", c.loc);
                    found_rte = v.rte;
                    found_att = static_cast<int>(i);
                }
            if (!rel.empty() && found_rte < 0 && col != "ctid" && col != "tableoid" &&
                !(p == place::copy_where && (col == "xmin" || col == "xmax" || col == "cmin" || col == "cmax")))
                return fail("42703", "column " + rel + "." + col + " does not exist", c.loc);
        }
        if (found_rte >= 0)
        {
            if (const range_entry& fr = s->q->rtable[static_cast<size_t>(found_rte)];
                cx().on_column && view_depth == 0 && fr.t == range_entry::type::relation && fr.rel && !fr.through_view)
                cx().on_column(c, *fr.rel, static_cast<int16_t>(found_att + 1));
            out = visible_column(*s->q, static_cast<uint16_t>(found_rte), static_cast<uint16_t>(found_att + 1), level,
                                 c.loc);
            if (!out)
                return fail("0A000", "a view column holding a sub-select cannot be read here", c.loc);
            if (level > 0)
                sc.q->has_sublinks = true;
            (void)p;
            return true;
        }
        if (p == place::copy_where && (col == "ctid" || col == "tableoid" || col == "xmin" || col == "xmax" ||
                                       col == "cmin" || col == "cmax"))
        {
            // The row is not stored yet when COPY FROM's WHERE reads it.
            fail("42P10", "system columns are not supported in COPY FROM WHERE conditions", 0);
            m_err.detail = "Column \"" + col + "\" is a system column.";
            return false;
        }
        if ((col == "ctid" || col == "tableoid") && p == place::partition_expression)
            return fail("42P17", "partition key expressions cannot contain system column references", c.loc);
        if (col == "ctid" || col == "tableoid")
        {
            // A system column of the one table the name can mean, when no column of that name hides it.
            int at = -1;
            for (const visible& v : s->names)
            {
                const range_entry& r = s->q->rtable[v.rte];
                if (r.t != range_entry::type::relation || !r.rel || r.proposed || r.through_view ||
                    (!rel.empty() ? !v.by_alias || r.alias != rel : !v.by_columns))
                    continue;
                if (at >= 0 && at != v.rte)
                    return fail("42702", "column reference \"" + col + "\" is ambiguous", c.loc);
                at = v.rte;
            }
            if (at >= 0 && col == "ctid" && p == place::check)
                return fail("42P10", "system column \"ctid\" reference in check constraint is invalid", c.loc);
            if (at >= 0)
            {
                range_entry& r = s->q->rtable[static_cast<size_t>(at)];
                if (level > 0)
                    sc.q->has_sublinks = true;
                const bool target = s->q->cmd != query::command::select && at == s->q->result_rte;
                if (col == "tableoid" && r.rel->k == relation_desc::kind::partitioned &&
                    (target || !r.inh_children.empty()))
                {
                    // A partitioned table's row is its leaf's, as Postgres' Append gives each child's own tableoid: a
                    // scan's hidden column each leaf fills, or past the target's columns, the leaf's oid in its program.
                    if (!r.tableoid_attno && !target)
                    {
                        r.types.push_back({types::oid, -1});
                        r.names.emplace_back();
                        r.hidden = static_cast<uint16_t>(r.hidden + 1);
                    }
                    if (!r.tableoid_attno)
                        r.tableoid_attno = static_cast<uint16_t>(r.types.size() + (target ? 1 : 0));
                    auto k = make<bound::column>();
                    k->rte = static_cast<uint16_t>(at);
                    k->attno = r.tableoid_attno;
                    k->levels_up = level;
                    k->type = {types::oid, -1};
                    k->loc = c.loc;
                    out = std::move(k);
                    return true;
                }
                if (col == "tableoid")
                {
                    out = typed_constant(std::to_string(r.rel->id), {types::oid, -1}, c.loc);
                    return true;
                }
                // ctid is the row id a table without a primary key keeps its rows by; the scan gives it at attno 0.
                if (!r.rel->hidden_key)
                    return fail("0A000", "ctid is kept only for tables without a primary key; \"" + r.rel->name +
                                             "\" has one", c.loc);
                r.wants_row_id = true;
                auto k = make<bound::column>();
                k->rte = static_cast<uint16_t>(at);
                k->attno = 0;
                k->levels_up = level;
                k->type = {types::tid, -1};
                k->loc = c.loc;
                out = std::move(k);
                return true;
            }
        }
        if (!rel.empty())
        {
            // The relation may be a level out; one named nowhere is an error at the innermost level.
            bool any = false;
            for (const visible& v : s->names)
                any |= v.by_alias && s->q->rtable[v.rte].alias == rel;
            if (any)
                return fail("42703", "column " + rel + "." + col + " does not exist", c.loc);
        }
    }
    // A function body's variable where no column of the statement has the name (variable_conflict use_column).
    if (m_cx.frame && f.size() <= 2)
    {
        // A RECORD variable no row was put in yet has no fields to read, nor a row.
        const pl_frame::record* r = m_cx.frame->record_of(rel.empty() ? col : rel);
        if (r && !r->shaped && (!rel.empty() || m_cx.frame->find("", col) < 0))
        {
            fail("55000", "record \"" + r->name + "\" is not assigned yet", c.loc);
            m_err.detail = "The tuple structure of a not-yet-assigned record is indeterminate.";
            return false;
        }
        if (frame_ref(rel, col, c.loc, out))
            return true;
    }
    if (!rel.empty())
        return missing_rte(sc, rel, c.loc);
    // A table's name alone, where no column has it, is its whole row (Postgres' transformColumnRef).
    if (whole_row(sc, col, c.loc, out))
        return true;
    return fail("42703", "column \"" + col + "\" does not exist", c.loc);
}

bool binder::frame_ref(const std::string& rec, const std::string& name, ast::loc_t loc, bound::expr_ptr& out)
{
    const pl_frame& fr = *m_cx.frame;
    const auto param = [&](size_t i) {
        if (i + 1 > m_params.size())
            m_params.resize(i + 1, {types::unknown, -1});
        m_params[i] = fr.slots[i].type;
        auto b = make<bound::param>();
        b->number = static_cast<int>(i + 1);
        b->type = fr.slots[i].type;
        b->loc = loc;
        return b;
    };
    if (const int at = fr.find(rec, name); at >= 0)
    {
        out = param(static_cast<size_t>(at));
        return true;
    }
    if (!rec.empty())
        return false;
    for (const pl_frame::record& r : fr.records)
        if (r.name == name)
        {
            auto row = make<bound::list>(bound::kind::row);
            for (size_t i = r.first; i < r.first + r.count; ++i)
                if (!fr.slots[i].name.empty())
                {
                    row->args.push_back(param(i));
                    row->names.push_back(fr.slots[i].name);
                }
            row->type = {r.row_type ? r.row_type : types::record, -1};
            row->loc = loc;
            out = std::move(row);
            return true;
        }
    return false;
}

bool binder::whole_row(scope& sc, const std::string& name, ast::loc_t loc, bound::expr_ptr& out)
{
    uint16_t level = 0;
    for (scope* s = &sc; s; s = s->outer, ++level)
        for (const visible& v : s->names)
        {
            if (!v.by_alias || s->q->rtable[v.rte].alias != name)
                continue;
            const range_entry& re = s->q->rtable[v.rte];
            // A function of one scalar value is that value whole, as Postgres' makeWholeRowVar makes it.
            if (re.t == range_entry::type::function && re.functions.size() == 1 && !re.ordinality && !re.record_columns &&
                !re.expand_row && re.types.size() == 1 && re.types[0].oid != types::record && !is_row_type(re.types[0].oid))
            {
                out = visible_column(*s->q, v.rte, 1, level, loc);
                if (level > 0)
                    sc.q->has_sublinks = true;
                return true;
            }
            auto r = make<bound::list>(bound::kind::row);
            // A table's or a view's whole row is of its row type, its fields named as the type's whatever the alias.
            // An updatable view's target reads its base table's row, as the view's own type.
            const relation_desc* of = re.through_view ? re.through_view.get()
                                    : re.view                                       ? re.view.get()
                                    : re.t == range_entry::type::relation && re.rel ? re.rel.get()
                                                                                    : nullptr;
            const bool typed = of && has_row_type(*of);
            std::vector<std::pair<std::string, type_ref>> fields;
            if (typed)
                composite_fields(row_type_of(*of), fields);
            const std::vector<std::string>& names = visible_names(re);
            for (size_t i = 0; i < names.size(); ++i)
                if (!names[i].empty())
                {
                    r->args.push_back(visible_column(*s->q, v.rte, static_cast<uint16_t>(i + 1), level, loc));
                    if (!r->args.back())
                        return fail("0A000", "a view column holding a sub-select cannot be read here", loc);
                    r->names.push_back(typed && r->names.size() < fields.size() ? fields[r->names.size()].first : names[i]);
                }
            r->type = {typed ? row_type_of(*of) : types::record, -1};
            r->loc = loc;
            if (level > 0)
                sc.q->has_sublinks = true;
            out = std::move(r);
            return true;
        }
    return false;
}

bool binder::missing_rte(scope& sc, const std::string& rel, ast::loc_t loc)
{
    // Postgres' errorMissingRTE: the name is a table's that an alias in sight renamed, or an entry's out of sight.
    for (scope* s = &sc; s; s = s->outer)
        for (size_t i = 0; i < s->q->rtable.size(); ++i)
        {
            const range_entry& r = s->q->rtable[i];
            const bool by_name = r.t == range_entry::type::relation && r.rel && r.rel->name == rel;
            if (r.alias != rel && !by_name)
                continue;
            const std::string msg = "invalid reference to FROM-clause entry for table \"" + rel + "\"";
            if (r.alias != rel)
                for (scope* t = &sc; t; t = t->outer)
                    for (const visible& v : t->names)
                        if (t->q == s->q && v.rte == i && v.by_alias)
                            return fail("42P01", msg, loc, "Perhaps you meant to reference the table alias \"" + r.alias + "\".");
            return fail_detail("42P01", msg, loc,
                               "There is an entry for table \"" + r.alias +
                                   "\", but it cannot be referenced from this part of the query.");
        }
    return fail("42P01", "missing FROM-clause entry for table \"" + rel + "\"", loc);
}

bool binder::row_compare(std::string_view name, const ast::list_expr& a, const ast::list_expr& b, scope& sc,
                         place p, ast::loc_t loc, bound::expr_ptr& out)
{
    if (a.items.size() != b.items.size())
        return fail("42601", "unequal number of entries in row expressions", loc);
    if (a.items.empty())
        return fail("0A000", "cannot compare rows of zero length", loc);
    const bool ne = name == "<>" || name == "!=";
    // The orderings of a btree family: the type's own, and text_pattern_ops' ~<~ family.
    const bool pattern = name == "~<~" || name == "~<=~" || name == "~>=~" || name == "~>~";
    const bool ordered = name == "<" || name == "<=" || name == ">" || name == ">=" || pattern;
    if (name != "=" && !ne && !ordered)
        return fail("42883", "could not determine interpretation of row comparison operator " + std::string(name), loc,
                    "Row comparison operators must be associated with btree operator families.");
    const auto pair = [&](size_t i, std::string_view o, bound::expr_ptr& r) {
        bound::expr_ptr l, x;
        return expr(*a.items[i], sc, p, l) && expr(*b.items[i], sc, p, x) &&
               op(o, std::move(l), std::move(x), loc, r) && boolean(r, "row comparison", loc);
    };
    const auto list = [&](bound::kind k) {
        auto l = make<bound::list>(k);
        l->type = {types::bool_, -1};
        l->loc = loc;
        return l;
    };
    if (!ordered)
    {
        auto all = list(ne ? bound::kind::or_ : bound::kind::and_);
        for (size_t i = 0; i < a.items.size(); ++i)
        {
            bound::expr_ptr c;
            if (!pair(i, ne ? "<>" : "=", c))
                return false;
            all->args.push_back(std::move(c));
        }
        out = std::move(all);
        return true;
    }
    // From the last pair back: a1 < b1 OR (a1 = b1 AND rest), the last pair with the operator itself.
    const std::string_view strict = !pattern ? name.substr(0, 1) : name[1] == '<' ? "~<~" : "~>~";
    bound::expr_ptr acc;
    if (!pair(a.items.size() - 1, name, acc))
        return false;
    for (size_t i = a.items.size() - 1; i-- > 0;)
    {
        bound::expr_ptr lt, eq;
        if (!pair(i, strict, lt) || !pair(i, "=", eq))
            return false;
        auto both = list(bound::kind::and_);
        both->args.push_back(std::move(eq));
        both->args.push_back(std::move(acc));
        auto either = list(bound::kind::or_);
        either->args.push_back(std::move(lt));
        either->args.push_back(std::move(both));
        acc = std::move(either);
    }
    out = std::move(acc);
    return true;
}

namespace
{
// MySQL's collation derivation of a string expression: a column's own, a constant's (the connection's), or none.
enum class derivation : uint8_t { none, ci, bin, coercible };
derivation derivation_of(const bound::expr& e)
{
    if (ci_text(e.type.oid))
        return derivation::ci;
    const type_info* t = type_of(e.type.oid);
    if (e.type.oid != types::unknown && (!t || t->cat != category::string))
        return derivation::none;
    switch (e.k)
    {
    case bound::kind::column: return derivation::bin;
    case bound::kind::constant:
    case bound::kind::param: return derivation::coercible;
    case bound::kind::cast:
    {
        // A cast keeps its value's collation, but COLLATE x_bin's.
        const auto& c = static_cast<const bound::cast&>(e);
        return c.bytewise ? derivation::bin : c.arg ? derivation_of(*c.arg) : derivation::coercible;
    }
    case bound::kind::call:
    {
        // A function's result takes its arguments': a column's over a constant's, a binary one's over a _ci one's.
        derivation d = derivation::coercible;
        for (const auto& a : static_cast<const bound::call&>(e).args)
            if (a)
                switch (derivation_of(*a))
                {
                case derivation::bin: return derivation::bin;
                case derivation::ci: d = derivation::ci; break;
                default: break;
                }
        return d;
    }
    default: return derivation::none;
    }
}
// The digits MySQL shows after the point of an exact number: an integer's none, a DECIMAL column's scale, a constant's
// own; -1 where nothing says (a float, a function), which shows the value's own digits.
int my_scale(const bound::expr& e)
{
    switch (e.type.oid)
    {
    case types::int2:
    case types::int4:
    case types::int8: return 0;
    case types::numeric:
        if (e.type.typmod >= 4)
            return (e.type.typmod - 4) & 0xffff;
        if (e.k == bound::kind::constant)
        {
            const auto& c = static_cast<const bound::constant&>(e);
            if (c.null || c.text.find_first_of("eE") != std::string::npos)
                return -1;
            const size_t dot = c.text.find('.');
            return dot == std::string::npos ? 0 : static_cast<int>(c.text.size() - dot - 1);
        }
        if (e.k == bound::kind::cast)
            return my_scale(*static_cast<const bound::cast&>(e).arg);
        return -1;
    // A DOUBLE's decimals ride in its typmod (MySQL sessions alone set one): PI()'s 6, and what arithmetic made of it.
    case types::float4:
    case types::float8: return e.type.typmod >= 0 && e.type.typmod < 31 ? e.type.typmod : -1;
    default: return -1;
    }
}

// The typmod a DOUBLE of MySQL's `decimals` d carries: none from 31 (NOT_FIXED_DEC) on.
int32_t my_float_decimals(int d) { return d >= 0 && d < 31 ? d : -1; }

// numeric(65, s) as a typmod: MySQL's decimals, which the MySQL front rounds the value to when it sends it.
int32_t my_decimals(int s) { return s < 0 ? -1 : ((65 << 16) | std::min(s, 30)) + 4; }

bool my_float(const bound::expr& e) { return e.type.oid == types::float4 || e.type.oid == types::float8; }
}   // namespace

bool binder::op(std::string_view name, bound::expr_ptr left, bound::expr_ptr right, ast::loc_t loc,
                bound::expr_ptr& out)
{
    // MySQL compares two strings by the collation of the one that has one, else by the connection's: 'a' = 'A' is
    // true under utf8mb4_0900_ai_ci, as is a function of a _ci column against a constant.
    if (m_cx.mysql && left && right &&
        (name == "=" || name == "<>" || name == "<" || name == ">" || name == "<=" || name == ">=" || name == "~~" ||
         name == "!~~") &&
        left->type.oid != types::citext && right->type.oid != types::citext &&
        !(ci_text(left->type.oid) && ci_text(right->type.oid)))
    {
        const derivation l = derivation_of(*left), r = derivation_of(*right);
        const auto fits = [](const bound::expr& x) {
            return ci_text(x.type.oid) || is_unknown(x) ||
                   can_coerce(x.type.oid, types::text_ai_ci, cast_context::assignment);
        };
        if (l != derivation::none && r != derivation::none && l != derivation::bin && r != derivation::bin &&
            (l == derivation::ci || r == derivation::ci || m_cx.ci_literals) && fits(*left) && fits(*right))
            for (bound::expr_ptr* x : {&left, &right})
                if (!ci_text((*x)->type.oid) &&
                    !coerce(*x, {types::text_ai_ci, -1}, cast_context::assignment, (*x)->loc ? (*x)->loc : loc))
                    return false;
        // An explicit COLLATE x_bin wins over a _ci side, which then compares as its text.
        const auto bytewise = [](const bound::expr& x) {
            return x.k == bound::kind::cast && static_cast<const bound::cast&>(x).bytewise;
        };
        for (auto [x, other] : {std::pair{&left, &right}, std::pair{&right, &left}})
            if (bytewise(**other) && ci_text((*x)->type.oid) &&
                !coerce(*x, {types::text, -1}, cast_context::explicit_, (*x)->loc ? (*x)->loc : loc))
                return false;
    }
    // MySQL compares and computes a string with a number as two doubles, the string read as the number it begins with.
    if (m_cx.mysql && left && (name == "=" || name == "<>" || name == "<" || name == ">" || name == "<=" ||
                               name == ">=" || name == "+" || name == "-" || name == "*" || name == "/"))
    {
        const auto cat = [](const bound::expr& e) {
            const type_info* t = type_of(e.type.oid);
            return t ? t->cat : category::unknown;
        };
        const bool ls = cat(*left) == category::string, rs = cat(*right) == category::string;
        const bool ln = cat(*left) == category::numeric, rn = cat(*right) == category::numeric;
        if ((ls && rn) || (rs && ln))
        {
            bound::expr_ptr& str = ls ? left : right;
            if (!coerce(str, {types::text, -1}, cast_context::assignment, str->loc))
                return false;
            std::vector<bound::expr_ptr> arg;
            arg.push_back(std::move(str));
            if (!call_of("socketley_my_double", std::move(arg), loc, str))
                return false;
        }
    }
    // MySQL reads a DATE, TIME or DATETIME beside a number as the number its digits spell: CURDATE() + 0 is 20261205.
    if (m_cx.mysql && left && (name == "=" || name == "<>" || name == "<" || name == ">" || name == "<=" ||
                               name == ">=" || name == "+" || name == "-" || name == "*" || name == "/" || name == "%"))
    {
        const auto temporal = [](const bound::expr& e) {
            return e.type.oid == types::date || e.type.oid == types::time || e.type.oid == types::timestamp ||
                   e.type.oid == types::timestamptz;
        };
        const auto number = [](const bound::expr& e) {
            const type_info* t = type_of(e.type.oid);
            return t && t->cat == category::numeric;
        };
        for (auto [x, other] : {std::pair{&left, &right}, std::pair{&right, &left}})
            if (temporal(**x) && number(**other))
            {
                const int fsp = (*x)->type.oid == types::date ? 0 : std::clamp((*x)->type.typmod, 0, 6);
                std::vector<bound::expr_ptr> arg;
                arg.push_back(std::move(*x));
                if (!call_of("socketley_my_number", std::move(arg), loc, *x))
                    return false;
                (*x)->type.typmod = my_decimals(fsp);
                break;
            }
    }
    // MySQL compares a DOUBLE with a number when both have fixed decimals d as equal within 5e-(d+1) (its
    // compare_real_fixed): PI() = 3.141593 is true.
    if (m_cx.mysql && left && (name == "=" || name == "<>" || name == "<" || name == ">" || name == "<=" || name == ">=") &&
        (my_float(*left) || my_float(*right)) && my_scale(*left) >= 0 && my_scale(*right) >= 0)
    {
        const int d = std::max(my_scale(*left), my_scale(*right));
        for (bound::expr_ptr* x : {&left, &right})
            if ((*x)->type.oid != types::float8 && !coerce(*x, {types::float8, -1}, cast_context::explicit_, (*x)->loc ? (*x)->loc : loc))
                return false;
        std::vector<bound::expr_ptr> args;
        args.push_back(std::move(left));
        args.push_back(std::move(right));
        args.push_back(typed_constant(std::to_string(d), {types::int4, -1}, loc));
        if (!call_of("socketley_my_cmp_fixed", std::move(args), loc, left))
            return false;
        right = typed_constant("0", {types::int4, -1}, loc);
    }
    if (m_cx.mysql && left && (name == "/" || name == "%"))
    {
        for (bound::expr_ptr* x : {&left, &right})
            if ((*x)->type.oid == types::bool_ &&
                !coerce(*x, {types::int4, -1}, cast_context::explicit_, (*x)->loc ? (*x)->loc : loc))
                return false;
        return my_divide(name, std::move(left), std::move(right), loc, out);
    }
    // MySQL's bit operators work on the 64 bits of any value and answer a BIGINT UNSIGNED.
    if (m_cx.mysql && right &&
        (left ? name == "&" || name == "|" || name == "#" || name == "<<" || name == ">>" : name == "~"))
    {
        const std::string fn = !left ? "socketley_my_bitnot" : name == "&" ? "socketley_my_bitand" : name == "|" ? "socketley_my_bitor"
                             : name == "#" ? "socketley_my_bitxor" : name == "<<" ? "socketley_my_shl" : "socketley_my_shr";
        std::vector<bound::expr_ptr> args;
        if (left)
            args.push_back(std::move(left));
        args.push_back(std::move(right));
        if (!call_of(fn, std::move(args), loc, out))
            return false;
        out->type.typmod = my_decimals(0);
        return true;
    }
    // MySQL shows a DECIMAL sum or difference with the larger scale of its operands, a product with both added.
    const int my_s = m_cx.mysql && left && (name == "+" || name == "-" || name == "*")
                         ? (name == "*" ? (my_scale(*left) < 0 || my_scale(*right) < 0 ? -1 : my_scale(*left) + my_scale(*right))
                                        : (my_scale(*left) < 0 || my_scale(*right) < 0 ? -1 : std::max(my_scale(*left), my_scale(*right))))
                     : m_cx.mysql && !left && name == "-" ? my_scale(*right)
                                                          : -1;
    resolved r;
    db_error e;
    const type_oid lt = left ? left->type.oid : 0;
    if (!resolve_operator(name, lt, right->type.oid, r, e))
    {
        // MySQL's comparisons are the numbers 0 and 1: a truth value no operator takes is an INT ((v = 'q') + 1).
        if (m_cx.mysql && (lt == types::bool_ || right->type.oid == types::bool_))
        {
            for (bound::expr_ptr* x : {&left, &right})
                if (*x && (*x)->type.oid == types::bool_ &&
                    !coerce(*x, {types::int4, -1}, cast_context::explicit_, (*x)->loc ? (*x)->loc : loc))
                    return false;
            return op(name, std::move(left), std::move(right), loc, out);
        }
        return fail_detail(e.sqlstate.empty() ? "42883" : e.sqlstate, e.message, loc, e.detail, e.hint);
    }
    auto c = make<bound::call>();
    c->func = r.func;
    c->op = std::string(name);
    c->type = r.result;
    c->loc = loc;
    // The arguments made the types the operator takes, an unknown literal taking it as it is.
    size_t i = 0;
    for (bound::expr_ptr* a : {&left, &right})
    {
        if (!*a)
            continue;
        // The type resolution chose for it, polymorphic ones made concrete.
        const type_oid want = i < r.args.size() ? r.args[i] : i < r.func->args.size() ? r.func->args[i] : (*a)->type.oid;
        if (is_unknown(**a) && want != types::any && want != types::anyelement && want != types::anyarray)
        {
            (*a)->type = {want, -1};
            note_param(**a);
            if (want == types::regclass && (*a)->k == bound::kind::constant &&
                !static_cast<bound::constant&>(**a).null &&
                !regclass_oid(static_cast<bound::constant&>(**a).text, (*a)->loc))
                return false;
        }
        else if (i < r.casts.size() && r.casts[i])
        {
            auto k = make<bound::cast>();
            k->how = r.casts[i];
            k->type = {r.casts[i]->to, -1};
            k->loc = (*a)->loc;
            k->arg = std::move(*a);
            *a = std::move(k);
        }
        c->args.push_back(std::move(*a));
        ++i;
    }
    if (my_s >= 0 && c->type.oid == types::numeric)
        c->type.typmod = my_decimals(my_s);
    else if (my_s >= 0 && (c->type.oid == types::float8 || c->type.oid == types::float4))
        c->type.typmod = my_float_decimals(my_s);
    out = std::move(c);
    return true;
}

bool binder::my_divide(std::string_view name, bound::expr_ptr left, bound::expr_ptr right, ast::loc_t loc,
                       bound::expr_ptr& out)
{
    // a DIV b arrives as a / socketley_my_div_int(b): the quotient truncated to a BIGINT.
    bool whole = false;
    if (right->k == bound::kind::call)
    {
        auto& m = static_cast<bound::call&>(*right);
        if (m.func && m.func->name == "socketley_my_div_int" && m.args.size() == 1)
        {
            whole = true;
            bound::expr_ptr inner = std::move(m.args[0]);
            right = std::move(inner);
        }
    }
    const auto category_of = [](const bound::expr& x) {
        const type_info* t = type_of(x.type.oid);
        return t ? t->cat : category::unknown;
    };
    // A string or an untyped literal is the double it begins with, as MySQL reads one in arithmetic.
    for (bound::expr_ptr* x : {&left, &right})
        if (is_unknown(**x) || category_of(**x) == category::string)
        {
            if (!coerce(*x, {types::text, -1}, cast_context::assignment, (*x)->loc ? (*x)->loc : loc))
                return false;
            std::vector<bound::expr_ptr> arg;
            arg.push_back(std::move(*x));
            if (!call_of("socketley_my_double", std::move(arg), loc, *x))
                return false;
        }
    for (bound::expr_ptr* x : {&left, &right})
        if (category_of(**x) != category::numeric)
            return fail("42883", "operator does not exist: " + format_type(left->type.oid, -1) + " " +
                                     std::string(name) + " " + format_type(right->type.oid, -1), loc);
    const bool dbl = !whole && (my_float(*left) || my_float(*right));
    const bool ints = name == "%" && !dbl && my_scale(*left) == 0 && my_scale(*right) == 0 &&
                      left->type.oid != types::numeric && right->type.oid != types::numeric;
    const type_oid t = dbl ? types::float8 : ints ? types::int8 : types::numeric;
    // A DOUBLE quotient has the larger decimals of the two plus div_precision_increment, a DECIMAL's the dividend's.
    const int s = name == "%" ? (my_scale(*left) < 0 || my_scale(*right) < 0 ? -1 : std::max(my_scale(*left), my_scale(*right)))
                  : dbl       ? (my_scale(*left) < 0 || my_scale(*right) < 0 ? -1 : std::max(my_scale(*left), my_scale(*right)) + 4)
                              : my_scale(*left) < 0 ? -1 : my_scale(*left) + 4;
    for (bound::expr_ptr* x : {&left, &right})
        if ((*x)->type.oid != t && !coerce(*x, {t, -1}, cast_context::explicit_, (*x)->loc ? (*x)->loc : loc))
            return false;
    std::vector<bound::expr_ptr> args;
    args.push_back(std::move(left));
    args.push_back(std::move(right));
    const std::string fn = std::string(whole ? "socketley_my_div_whole" : name == "/" ? "socketley_my_div" : "socketley_my_mod") +
                           (m_my_writes ? "_strict" : "");
    if (!call_of(fn, std::move(args), loc, out))
        return false;
    if (!dbl && !whole && t == types::numeric)
        out->type.typmod = my_decimals(s);
    else if (dbl && !whole && out->type.oid == types::float8)
        out->type.typmod = my_float_decimals(s);
    return true;
}

std::string binder::function_sql(oid function) const
{
    if (const function_desc* f = m_cx.catalog ? m_cx.catalog->function(function) : nullptr)
    {
        const schema_desc* sd = m_cx.catalog->schema(f->schema);
        return (sd ? quote_identifier(sd->name) + "." : std::string()) + quote_identifier(f->name);
    }
    for (const func_info& f : functions())
        if (f.oid == function)
            return "pg_catalog." + quote_identifier(f.name);
    return std::string();
}

bool binder::bind_rewritten(const std::string& text, scope& sc, place p, ast::loc_t loc, bound::expr_ptr& out)
{
    std::vector<ast::statement_ptr> st;
    ast::parse_error pe;
    if (!ast::parse(text, st, pe) || st.size() != 1 || st[0]->kind != ast::stmt_kind::select)
        return fail("XX000", "the rewritten expression \"" + text.substr(7) + "\" does not parse: " + pe.message, loc);
    const auto& sel = static_cast<const ast::select_statement&>(*st[0]);
    if (!sel.select || sel.select->targets.size() != 1)
        return fail("XX000", "the rewritten expression \"" + text.substr(7) + "\" is not one expression", loc);
    const ast::expr& x = *sel.select->targets[0].value;
    m_rewritten.push_back(std::move(st[0]));
    return expr(x, sc, p, out);
}

bool binder::user_operator(const ast::op_expr& o, const bound::expr* l, const bound::expr& r, scope& sc, place p,
                           bool& used, bound::expr_ptr& out)
{
    const catalog_view& cat = *m_cx.catalog;
    // OPERATOR(schema.op)'s schema, else the search path's, in its order.
    std::vector<oid> schemas;
    if (!o.op_schema.parts.empty())
    {
        if (const schema_desc* sd = find_schema(m_cx, o.op_schema.last()))
            schemas.push_back(sd->id);
    }
    else
        for (const std::string& name : m_cx.search_path)
            if (const schema_desc* sd = find_schema(m_cx, name))
                schemas.push_back(sd->id);
    std::vector<const operator_desc*> cands;
    for (const oid s : schemas)
        for (const operator_desc& x : cat.operators())
            if (x.schema == s && x.function && x.name == o.op && (x.left != 0) == (l != nullptr))
                cands.push_back(&x);
    if (cands.empty())
        return true;
    // binary_oper_exact: an unknown operand taken as the other side's type.
    const bool lu = l && is_unknown(*l), ru = is_unknown(r);
    const type_oid lt = l ? (lu && !ru ? r.type.oid : l->type.oid) : 0;
    const type_oid rt = ru && l && !lu ? l->type.oid : r.type.oid;
    resolved br;
    db_error be;
    const bool builtin = resolve_operator(o.op, l ? l->type.oid : 0, r.type.oid, br, be);
    // pg_catalog comes first on the path: a built-in operator of exactly the operands' types is taken.
    if (builtin && !lu && !ru && br.func && br.func->args.size() == (l ? 2u : 1u) &&
        (!l || br.func->args[0] == l->type.oid) && br.func->args.back() == r.type.oid)
        return true;
    const operator_desc* pick = nullptr;
    if (!(lu && ru))
        for (const operator_desc* c : cands)
            if ((!l || c->left == lt) && c->right == rt)
            {
                pick = c;
                break;
            }
    if (!pick && builtin)
        return true;
    if (!pick)
    {
        // oper_select_candidate: the operands cast implicitly, the most exact matches taken, two of them refused.
        int best = -1, ties = 0;
        for (const operator_desc* c : cands)
        {
            int exact = 0;
            const auto fits = [&](const bound::expr& e, type_oid want) {
                if (is_unknown(e))
                    return true;
                exact += e.type.oid == want;
                return e.type.oid == want || can_coerce(e.type.oid, want, cast_context::implicit);
            };
            if ((l && !fits(*l, c->left)) || !fits(r, c->right))
                continue;
            if (exact > best)
                pick = c, best = exact, ties = 0;
            else if (exact == best)
                ++ties;
        }
        if (!pick)
            return true;
        if (ties)
        {
            const auto tn = [&](const bound::expr& e) { return format_type(cat, e.type.oid, -1, m_cx.search_path); };
            return fail("42725", "operator is not unique: " + (l ? tn(*l) + " " : std::string()) + o.op + " " + tn(r),
                        o.loc, "Could not choose a best candidate operator. You might need to add explicit type casts.");
        }
    }
    const std::string fn = function_sql(pick->function);
    if (fn.empty())
        return fail("42883", "the function of operator " + o.op + " does not exist", o.loc);
    const auto arg = [&](const ast::expr& e, type_oid t) {
        return "CAST((" + ast::to_sql(e) + ") AS " + format_type(cat, t, -1, m_cx.search_path) + ")";
    };
    used = true;
    if (!bind_rewritten("SELECT " + fn + "(" + (o.left ? arg(*o.left, pick->left) + ", " : std::string()) +
                            arg(*o.right, pick->right) + ")",
                        sc, p, o.loc, out))
        return false;
    if (out && out->k == bound::kind::call)
        static_cast<bound::call&>(*out).user_op = o.op;
    return true;
}

bool binder::user_cast(bound::expr_ptr& e, const cast_desc& c, type_ref to, ast::loc_t loc)
{
    const std::string what = "cast from " + format_type(*m_cx.catalog, e->type.oid, -1, m_cx.search_path) + " to " +
                             format_type(*m_cx.catalog, to.oid, -1, m_cx.search_path);
    if (c.method == 'b')
    {
        // Binary-coercible: the same bytes read as the target type.
        e->type = to;
        return true;
    }
    if (c.method == 'i')
    {
        // Through the text forms by the built-in I/O conversions, not by coerce, which would find this cast again.
        for (const type_ref step : {type_ref{types::text, -1}, to})
        {
            if (e->type.oid == step.oid)
                continue;
            const cast_info* how = find_cast(e->type.oid, step.oid);
            if (!how)
                return fail("42846", "cannot cast type " + format_type(e->type.oid, -1) + " to " +
                                         format_type(step.oid, -1), loc);
            auto k = make<bound::cast>();
            k->how = how;
            k->type = step;
            k->loc = loc;
            k->explicit_ = true;
            k->arg = std::move(e);
            e = std::move(k);
        }
        return true;
    }
    const function_desc* f = m_cx.catalog->function(c.function);
    if (!f)
        return fail("42883", "the function of the " + what + " does not exist", loc);
    if (!f->lua())
        return fail("0A000", what + " calls function " + f->name + " in language " + f->language +
                                 ", which is applied where CAST names it, not implicitly here", loc,
                    "Write the cast as CAST(value AS type), or make the function LANGUAGE lua.");
    const std::vector<type_oid> sig = f->signature();
    auto call = make<bound::call>();
    call->func = routine_info(*f);
    call->loc = loc;
    e->type = {sig[0], -1};
    call->args.push_back(std::move(e));
    if (sig.size() > 1)
        call->args.push_back(typed_constant(std::to_string(to.typmod), {types::int4, -1}, loc));
    if (sig.size() > 2)
        call->args.push_back(typed_constant("true", {types::bool_, -1}, loc));
    call->type = to;
    e = std::move(call);
    return true;
}

bool binder::routine_call(const function_desc& fn, type_ref result, const std::vector<std::string>& args_sql,
                          const std::vector<type_ref>& types, scope& sc, place p, ast::loc_t loc, bound::expr_ptr& out)
{
    const std::string what = "function " + fn.name + " in language " + fn.language;
    if (const char* where = catalog_place(p))
        return fail("0A000", what + " cannot be called in a " + where + " here", loc);
    const bool pl = fn.language == "plpgsql";
    // A set's rows are the elements of an array the call gives, which FROM reads one by one and a select list unnests.
    const bool set = fn.returns_set;
    type_ref value = result;
    if (set)
    {
        const type_info* ti = type_of(result.oid);
        if (!ti || !ti->array)
            return fail("0A000", what + " returns a set of a type without an array type, which a query does not take "
                                        "here", loc);
        value = {ti->array, -1};
    }
    // A LANGUAGE sql function's call inside its own body runs the body's subplan again.
    const bool again = !pl && std::find(m_routines.begin(), m_routines.end(), fn.id) != m_routines.end();
    // The frame's columns: the parameters ($n for one without a name, PL/pgSQL numbering its OUT ones too, each NULL
    // until set), and for PL/pgSQL FOUND and the variables.
    std::vector<std::string> names, values;
    std::vector<type_ref> slot_types;
    std::vector<size_t> inputs;
    size_t in = 0, pos = 0;
    for (const function_desc::arg& a : fn.args)
    {
        const bool input = a.mode == 'i' || a.mode == 'b' || a.mode == 'v';
        if (!input && !pl)
            continue;
        ++pos;
        names.push_back(a.name.empty() ? "$" + std::to_string(pl ? pos : in + 1) : a.name);
        if (input && in < args_sql.size())
        {
            inputs.push_back(names.size() - 1);
            values.push_back(args_sql[in]);
            slot_types.push_back(types[in]);
            ++in;
            continue;
        }
        if (polymorphic_any(a.type.oid) || polymorphic_compatible(a.type.oid))
            return fail("0A000", what + " has a polymorphic OUT parameter, which a query does not take from it here",
                        loc);
        values.push_back("CAST(NULL AS " + format_type(*m_cx.catalog, a.type.oid, a.type.typmod, m_cx.search_path) +
                         ")");
        slot_types.push_back(a.type);
    }
    if (pl)
    {
        pl_block blk;
        db_error pe;
        if (!parse_plpgsql(fn.body, blk, pe))
            return fail(pe.sqlstate, pe.message, loc);
        if (const std::string why = query_function_refusal(blk, fn.name); !why.empty())
            return fail("0A000", why, loc);
        pl_frame pf;
        for (size_t i = 0; i < names.size(); ++i)
            pf.slots.push_back({"", names[i], slot_types[i]});
        bind_error be;
        if (!declare_vars(blk, m_cx, pf, be))
        {
            m_err = be;
            return false;
        }
        names.push_back("found");
        values.push_back("false");
        for (size_t i = 0; i < blk.vars.size(); ++i)
        {
            // A record variable's own slot holds nothing; its fields are slots past the frame's row.
            const type_ref t = pf.slots[slot_types.size() + i].type;
            const bool record = !pf.slots[slot_types.size() + i].record.empty();
            names.push_back(record ? "pl_record_" + std::to_string(i) : blk.vars[i].name);
            values.push_back(record ? std::string("CAST(NULL AS boolean)")
                                    : "CAST(NULL AS " + format_type(*m_cx.catalog, t.oid, t.typmod, m_cx.search_path) +
                                          ")");
        }
    }
    std::string text = pl ? "SELECT *" : "SELECT NULL";
    if (!names.empty())
    {
        text += " FROM (VALUES (";
        for (size_t i = 0; i < values.size(); ++i)
            text += (i ? ", " : "") + values[i];
        text += ")) AS " + quote_identifier(fn.name) + "(";
        for (size_t i = 0; i < names.size(); ++i)
            text += (i ? ", " : "") + quote_identifier(names[i]);
        text += ")";
        // A STRICT function's NULL argument leaves no frame, so no run and a NULL.
        for (size_t i = 0; fn.strict && i < inputs.size(); ++i)
            text += (i ? " AND " : " WHERE ") + quote_identifier(names[inputs[i]]) + " IS NOT NULL";
    }
    std::vector<ast::statement_ptr> stmts;
    ast::parse_error pe;
    if (!ast::parse(text, stmts, pe) || stmts.size() != 1 || stmts[0]->kind != ast::stmt_kind::select)
        return fail("XX000", "the frame of function " + fn.name + " does not parse: " + pe.message, loc);
    const uint32_t volatile_before = m_volatile_calls;
    std::unique_ptr<query> rq;
    const place was = std::exchange(sc.at, p);
    const bool framed = select(*static_cast<const ast::select_statement&>(*stmts[0]).select, &sc, rq);
    sc.at = was;
    if (!framed)
        return false;
    if (pl)
    {
        rq->routine = &fn;
        rq->routine_result = value;
    }
    else if (again)
    {
        // The body's subplan, which the planner has placed by the time it reaches this call.
        auto m = make<bound::sublink>();
        m->again = fn.id;
        m->level = bound::sublink::frame::inner;
        m->rerun = fn.volatility == 'v';
        m->t = set ? bound::sublink::form::array : bound::sublink::form::scalar;
        m->type = value;
        m->loc = loc;
        m->sub = std::make_unique<query>();
        target_entry te;
        te.e = typed_constant("", result, loc, true);
        te.name = fn.name;
        m->sub->targets.push_back(std::move(te));
        m_recursed.insert(fn.id);
        rq->has_sublinks = true;
        rq->sublinks.push_back(m->sub.get());
        rq->targets[0].e = std::move(m);
        rq->targets[0].name = fn.name;
    }
    else
    {
        // The body: RETURN's expression, or a string's SELECTs, the last one's rows the result.
        std::string body = fn.body;
        if (sql_standard_body(fn))
            body = "SELECT " + body.substr(7);
        std::vector<ast::statement_ptr> bs;
        if (!ast::parse(body, bs, pe))
            return fail(pe.sqlstate.empty() ? "42601" : pe.sqlstate, pe.message, loc);
        if (bs.empty())
            return fail("0A000", what + " has no statement to run in a query here", loc);
        for (const ast::statement_ptr& st : bs)
            if (st->kind != ast::stmt_kind::select ||
                static_cast<const ast::select_statement&>(*st).select->into)
                return fail("0A000", what + " runs SELECTs in a query: the statement \"" +
                                         ast::to_sql(*st).substr(0, 60) + "\" is not supported in it; use CALL or DO "
                                                                         "for it", loc);
        // Several: each runs to its end before the next, as Postgres runs them, the last one's rows the result.
        if (bs.size() > 1)
        {
            std::string seq = "SELECT socketley_last.* FROM ";
            for (size_t i = 0; i + 1 < bs.size(); ++i)
            {
                const std::string n = "socketley_s" + std::to_string(i + 1);
                seq += (i ? ", LATERAL (SELECT count(" : "(SELECT count(") + n + "_r.*) AS socketley_n FROM (" +
                       ast::to_sql(*bs[i]) + ") AS " + n + "_r" +
                       (i ? " WHERE socketley_s" + std::to_string(i) + ".socketley_n >= 0" : std::string()) + ") AS " + n;
            }
            seq += ", LATERAL (SELECT * FROM (" + ast::to_sql(*bs.back()) + ") AS socketley_l WHERE socketley_s" +
                   std::to_string(bs.size() - 1) + ".socketley_n >= 0) AS socketley_last";
            bs.clear();
            if (!ast::parse(seq, bs, pe) || bs.size() != 1)
                return fail("XX000", "the statements of function " + fn.name + " do not parse in sequence: " + pe.message,
                            loc);
        }
        else if (static_cast<const ast::select_statement&>(*bs[0]).select->t != ast::select_stmt::type::simple)
        {
            // A UNION's columns, which a composite result builds its row of, are a plain select's over it.
            const std::string wrapped = "SELECT * FROM (" + ast::to_sql(*bs[0]) + ") AS socketley_r";
            bs.clear();
            if (!ast::parse(wrapped, bs, pe) || bs.size() != 1)
                return fail("XX000", "the body of function " + fn.name + " does not parse: " + pe.message, loc);
        }
        scope fsc;
        fsc.q = rq.get();
        if (!names.empty())
            fsc.names.push_back({0, true, true});
        const scope* frame_was = std::exchange(m_param_frame, &fsc);
        const size_t count_was = std::exchange(m_param_count, args_sql.size());
        const bool rerun_was = std::exchange(m_rerun_sublinks, fn.volatility == 'v');
        m_routines.push_back(fn.id);
        std::unique_ptr<query> bq;
        const bool bound = select(*static_cast<const ast::select_statement&>(*bs[0]).select, &fsc, bq);
        m_routines.pop_back();
        m_param_frame = frame_was;
        m_param_count = count_was;
        m_rerun_sublinks = rerun_was;
        if (!bound)
            return false;
        std::vector<size_t> shown;
        for (size_t i = 0; i < bq->targets.size(); ++i)
            if (!bq->targets[i].junk)
                shown.push_back(i);
        if (shown.size() == 1)
        {
            if (result.oid != void_type_oid && !coerce(bq->targets[shown[0]].e, result, cast_context::assignment, loc))
                return false;
        }
        else if (shown.size() > 1 && (is_row_type(result.oid) || result.oid == types::record))
        {
            // Several columns are the fields of a composite result: the OUT parameters, or the type's.
            std::vector<std::pair<std::string, type_ref>> fields;
            for (const function_desc::arg& a : fn.args)
                if (a.mode == 'o' || a.mode == 'b' || a.mode == 't')
                    fields.emplace_back(a.name, a.type);
            if (fields.empty())
                composite_fields(result.oid, fields);
            if (!fields.empty() && fields.size() != shown.size())
            {
                m_err.detail = "Final statement returns " + std::to_string(shown.size()) + " columns.";
                return fail("42P13", "return type mismatch in function declared to return " +
                                         format_type(*m_cx.catalog, result.oid, result.typmod, m_cx.search_path), loc);
            }
            // GROUP BY, ORDER BY and DISTINCT name targets by their place: those stay, junk, and the row takes copies.
            std::vector<bool> named(bq->targets.size(), false);
            for (const uint16_t g : bq->group_by)
                named[g] = true;
            for (const auto& set_ : bq->grouping_sets)
                for (const uint16_t g : set_)
                    named[g] = true;
            for (const order_key& o : bq->order_by)
                named[o.target] = true;
            for (const order_key& o : bq->distinct_on)
                named[o.target] = true;
            auto row = make<bound::list>(bound::kind::row);
            for (size_t k2 = 0; k2 < shown.size(); ++k2)
            {
                const size_t i = shown[k2];
                row->names.push_back(fields.empty() ? bq->targets[i].name : fields[k2].first);
                bound::expr_ptr v = named[i] ? clone_shifted(*bq->targets[i].e, 0, true) : std::move(bq->targets[i].e);
                if (!v)
                    return fail("0A000", "a grouped or sorted column of a function's result that holds a sub-select or "
                                         "window call is not supported", loc);
                if (!fields.empty() && !coerce(v, fields[k2].second, cast_context::assignment, loc))
                    return false;
                row->args.push_back(std::move(v));
                bq->targets[i].junk = true;
                if (!bq->targets[i].e)
                    bq->targets[i].e = typed_constant("", {types::int4, -1}, loc, true);
            }
            row->type = result;
            row->loc = loc;
            target_entry te;
            te.e = std::move(row);
            te.name = bq->targets[shown[0]].name;
            bq->targets.push_back(std::move(te));
        }
        else
        {
            m_err.detail = "Final statement must return exactly one column.";
            return fail("42P13", "return type mismatch in function declared to return " +
                                     format_type(*m_cx.catalog, result.oid, result.typmod, m_cx.search_path), loc);
        }
        if (!set && !bq->limit)
            bq->limit = typed_constant("1", {types::int8, -1}, loc);
        auto bl = make<bound::sublink>();
        bl->level = bound::sublink::frame::inner;
        bl->rerun = fn.volatility == 'v';
        bl->t = set ? bound::sublink::form::array : bound::sublink::form::scalar;
        bl->type = value;
        bl->loc = loc;
        bl->sub = std::move(bq);
        // A body that calls itself is planned before its calls, which run its subplan.
        if (m_recursed.erase(fn.id) &&
            std::find(m_routines.begin(), m_routines.end(), fn.id) == m_routines.end())
            bl->body_of = fn.id;
        rq->has_sublinks = true;
        rq->sublinks.push_back(bl->sub.get());
        rq->targets[0].e = std::move(bl);
        rq->targets[0].name = fn.name;
    }
    auto r = make<bound::sublink>();
    r->t = bound::sublink::form::scalar;
    r->type = value;
    r->loc = loc;
    r->sub = std::move(rq);
    r->level = pl ? bound::sublink::frame::pl_call : bound::sublink::frame::sql_call;
    r->in_from = p == place::function_args;
    // A volatile function, or one of volatile arguments, runs for each row.
    r->rerun = fn.volatility == 'v' || m_volatile_calls != volatile_before;
    m_volatile_calls += fn.volatility == 'v';
    sc.q->has_sublinks = true;
    sc.q->sublinks.push_back(r->sub.get());
    out = std::move(r);
    if (p == place::function_args)
    {
        // FROM reads the value as its row, or the array as its rows.
        m_from_routines.push_back({out.get(), &fn, set});
        return true;
    }
    if (!set)
        return true;
    // In a select list the rows are the array's elements, as unnest gives them.
    std::vector<bound::expr_ptr> arg;
    arg.push_back(std::move(out));
    return call_of("unnest", std::move(arg), loc, out);
}

bool binder::sublink(const ast::sublink_expr& s, scope& sc, place p, bound::expr_ptr& out)
{
    if (const char* where = catalog_place(p))
        return fail("0A000", std::string("cannot use subquery in ") + where, s.loc);
    auto l = make<bound::sublink>();
    l->loc = s.loc;
    l->rerun = m_rerun_sublinks;
    const place was = std::exchange(sc.at, p);
    const bool bound = select(*s.sub, &sc, l->sub);
    sc.at = was;
    if (!bound)
        return false;
    sc.q->has_sublinks = true;
    sc.q->sublinks.push_back(l->sub.get());
    const auto visible_targets = [&] {
        size_t n = 0;
        for (const target_entry& t : l->sub->targets)
            n += !t.junk;
        return n;
    };
    switch (s.t)
    {
    case ast::sublink_expr::type::exists:
        l->t = bound::sublink::form::exists;
        l->type = {types::bool_, -1};
        break;
    case ast::sublink_expr::type::scalar:
    case ast::sublink_expr::type::array:
    {
        if (visible_targets() != 1)
            return fail("42601", "subquery must return only one column", s.loc);
        const type_ref t = l->sub->targets.front().e->type;
        if (s.t == ast::sublink_expr::type::scalar)
        {
            l->t = bound::sublink::form::scalar;
            l->type = t.oid == types::unknown ? type_ref{types::text, -1} : t;
        }
        else
        {
            l->t = bound::sublink::form::array;
            const type_info* ti = type_of(t.oid == types::unknown ? types::text : t.oid);
            if (!ti || !ti->array)
                return fail("42704", "could not find array type for data type", s.loc);
            l->type = {ti->array, -1};
        }
        break;
    }
    case ast::sublink_expr::type::any:
    case ast::sublink_expr::type::all:
    {
        if (visible_targets() != 1)
            return fail("42601", "subquery has too many columns", s.loc);
        bound::expr_ptr left;
        if (!expr(*s.test, sc, p, left))
            return false;
        // The comparison is resolved against the subquery's column, which the sublink compares each row with.
        auto probe = make<bound::param>();
        probe->type = l->sub->targets.front().e->type;
        bound::expr_ptr cmp;
        bound::expr_ptr probe_e = std::move(probe);
        if (!op(s.op.empty() ? "=" : s.op, std::move(left), std::move(probe_e), s.loc, cmp))
            return false;
        auto& call = static_cast<bound::call&>(*cmp);
        if (call.type.oid != types::bool_)
            return fail("42809", "op ANY/ALL (array) requires operator to yield boolean", s.loc);
        // An operator that takes the column as another type (numeric >= ALL (SELECT int)) gets its rows as that type.
        const type_ref want = call.args[1]->type;
        const auto coerce_out = [&](auto& self, query& q) -> bool {
            if (q.set_op && !(self(self, *q.set_left) && self(self, *q.set_right)))
                return false;
            for (target_entry& t : q.targets)
                if (!t.junk)
                {
                    if (q.set_op)
                        t.e->type = want;
                    else if (!coerce(t.e, want, cast_context::implicit, s.loc))
                        return false;
                    break;
                }
            return true;
        };
        if (want.oid != l->sub->targets.front().e->type.oid && !coerce_out(coerce_out, *l->sub))
            return false;
        l->t = s.t == ast::sublink_expr::type::any ? bound::sublink::form::any : bound::sublink::form::all;
        l->cmp = call.func;
        l->op = s.op.empty() ? "=" : s.op;
        l->test = std::move(call.args[0]);
        l->type = {types::bool_, -1};
        break;
    }
    }
    out = std::move(l);
    if (s.negated)
    {
        auto n = make<bound::list>(bound::kind::not_);
        n->type = {types::bool_, -1};
        n->loc = s.loc;
        n->args.push_back(std::move(out));
        out = std::move(n);
    }
    return true;
}

namespace
{

// pg_proc's proargnames and proargdefaults of the built-in functions that have them, one entry per signature whose
// names differ (regexp_replace's flags and start); a default as its text and type.
struct named_signature
{
    std::string_view name;
    std::vector<std::string_view> params;
    std::vector<std::pair<std::string_view, type_oid>> defaults;   // of the last parameters, in order
};

const std::vector<named_signature>& named_signatures()
{
    using namespace types;
    static const std::vector<named_signature> v = {
        {"make_interval", {"years", "months", "weeks", "days", "hours", "mins", "secs"},
         {{"0", int4}, {"0", int4}, {"0", int4}, {"0", int4}, {"0", int4}, {"0", int4}, {"0.0", float8}}},
        {"make_date", {"year", "month", "day"}, {}},
        {"make_time", {"hour", "min", "sec"}, {}},
        {"make_timestamp", {"year", "month", "mday", "hour", "min", "sec"}, {}},
        {"make_timestamptz", {"year", "month", "mday", "hour", "min", "sec", "timezone"}, {}},
        {"jsonb_set", {"jsonb_in", "path", "replacement", "create_if_missing"}, {{"true", bool_}}},
        {"jsonb_insert", {"jsonb_in", "path", "replacement", "insert_after"}, {{"false", bool_}}},
        {"jsonb_set_lax", {"jsonb_in", "path", "replacement", "create_if_missing", "null_value_treatment"},
         {{"true", bool_}, {"use_json_null", text}}},
        {"jsonb_path_exists", {"target", "path", "vars", "silent"}, {{"{}", jsonb}, {"false", bool_}}},
        {"jsonb_path_exists_tz", {"target", "path", "vars", "silent"}, {{"{}", jsonb}, {"false", bool_}}},
        {"jsonb_path_match", {"target", "path", "vars", "silent"}, {{"{}", jsonb}, {"false", bool_}}},
        {"jsonb_path_match_tz", {"target", "path", "vars", "silent"}, {{"{}", jsonb}, {"false", bool_}}},
        {"jsonb_path_query", {"target", "path", "vars", "silent"}, {{"{}", jsonb}, {"false", bool_}}},
        {"jsonb_path_query_tz", {"target", "path", "vars", "silent"}, {{"{}", jsonb}, {"false", bool_}}},
        {"jsonb_path_query_array", {"target", "path", "vars", "silent"}, {{"{}", jsonb}, {"false", bool_}}},
        {"jsonb_path_query_array_tz", {"target", "path", "vars", "silent"}, {{"{}", jsonb}, {"false", bool_}}},
        {"jsonb_path_query_first", {"target", "path", "vars", "silent"}, {{"{}", jsonb}, {"false", bool_}}},
        {"jsonb_path_query_first_tz", {"target", "path", "vars", "silent"}, {{"{}", jsonb}, {"false", bool_}}},
        {"regexp_count", {"string", "pattern", "start", "flags"}, {}},
        {"regexp_instr", {"string", "pattern", "start", "N", "endoption", "flags", "subexpr"}, {}},
        {"regexp_like", {"string", "pattern", "flags"}, {}},
        {"regexp_match", {"string", "pattern", "flags"}, {}},
        {"regexp_matches", {"string", "pattern", "flags"}, {}},
        {"regexp_replace", {"string", "pattern", "replacement", "flags"}, {}},
        {"regexp_replace", {"string", "pattern", "replacement", "start", "N", "flags"}, {}},
        {"regexp_split_to_array", {"string", "pattern", "flags"}, {}},
        {"regexp_split_to_table", {"string", "pattern", "flags"}, {}},
        {"regexp_substr", {"string", "pattern", "start", "N", "flags", "subexpr"}, {}},
    };
    return v;
}

}   // namespace

bool binder::named_args(const ast::func_call& f, std::vector<bound::expr_ptr>& args)
{
    const std::string name = f.name.last();
    for (size_t i = 0; i < f.arg_names.size(); ++i)
        for (size_t j = 0; j < i; ++j)
            if (!f.arg_names[i].empty() && f.arg_names[i] == f.arg_names[j])
                return fail("42601", "argument name \"" + f.arg_names[i] + "\" used more than once", f.args[i]->loc);
    for (const named_signature& s : named_signatures())
    {
        if (s.name != name || f.args.size() > s.params.size())
            continue;
        std::vector<int> slot(s.params.size(), -1);
        bool fits = true;
        int last = -1;
        for (size_t i = 0; i < f.args.size() && fits; ++i)
        {
            size_t at = i;
            if (!f.arg_names[i].empty())
            {
                const auto it = std::find(s.params.begin(), s.params.end(), f.arg_names[i]);
                fits = it != s.params.end() && slot[static_cast<size_t>(it - s.params.begin())] < 0;
                at = fits ? static_cast<size_t>(it - s.params.begin()) : 0;
            }
            if (fits)
            {
                slot[at] = static_cast<int>(i);
                last = std::max(last, static_cast<int>(at));
            }
        }
        // The parameters before the last one given take their defaults; one without a default does not fit.
        const size_t first_default = s.params.size() - s.defaults.size();
        for (int i = 0; i <= last && fits; ++i)
            fits = slot[static_cast<size_t>(i)] >= 0 || static_cast<size_t>(i) >= first_default;
        if (!fits)
            continue;
        std::vector<bound::expr_ptr> in_order;
        for (int i = 0; i <= last; ++i)
        {
            const auto k = static_cast<size_t>(i);
            if (slot[k] >= 0)
                in_order.push_back(std::move(args[static_cast<size_t>(slot[k])]));
            else
            {
                const auto& [text, type] = s.defaults[k - first_default];
                in_order.push_back(typed_constant(std::string(text), {type, -1}, f.loc));
            }
        }
        args = std::move(in_order);
        return true;
    }
    std::string sig;
    for (size_t i = 0; i < args.size(); ++i)
        sig += (i ? ", " : "") + (f.arg_names[i].empty() ? "" : f.arg_names[i] + " => ") +
               std::string(message_type_name(args[i]->type.oid));
    return routine_miss(f, "function " + name + "(" + sig + ") does not exist", args.size(), false, false);
}

namespace
{

// The nearest level a call's arguments read columns of, which Postgres makes the level of the aggregate or GROUPING;
// 0 when they read none.
uint16_t call_level(const std::vector<bound::expr_ptr>& args)
{
    int lowest = -1;
    const std::function<void(const bound::expr&)> find = [&](const bound::expr& x) {
        if (x.k == bound::kind::column)
        {
            const int l = static_cast<const bound::column&>(x).levels_up;
            lowest = lowest < 0 ? l : std::min(lowest, l);
        }
        detail::each_child(x, find);
    };
    for (const auto& a : args)
        if (a)
            find(*a);
    return static_cast<uint16_t>(std::max(lowest, 0));
}

}   // namespace

bool binder::outer_call(const ast::func_call& f, scope& sc, uint16_t level, bound::expr_ptr& twin, uint16_t& id)
{
    scope* up = &sc;
    for (uint16_t i = 0; i < level && up; ++i)
        up = up->outer;
    if (!up || !up->q)
        return fail("XX000", "the level of an outer aggregate is not in reach", f.loc);
    const bool grouping = f.name.last() == "grouping";
    if (up->in_from)
        return fail("42803", std::string(grouping ? "grouping operations" : "aggregate functions") +
                                 " are not allowed in FROM clause of their own query level", f.loc);
    if (!func(f, *up, up->at, twin))
        return false;
    id = ++m_outer_ids;
    up->q->outer_owned.emplace_back(id, std::move(twin));
    return true;
}

bool binder::func(const ast::func_call& f, scope& sc, place p, bound::expr_ptr& out)
{
    const std::string name = f.name.last();
    // CALL's procedure is the outermost call; the calls among its arguments are functions.
    routine_pick* const calling = std::exchange(m_calling, nullptr);
    // CALL's procedure, not a function a top-level SELECT runs as CALL runs one.
    const bool proc = calling && !calling->function;
    // GROUPING(a, b): the grouping set of the row, read off the aggregate above (db_plan.cpp).
    if (f.name.parts.size() == 1 && name == "grouping")
    {
        if (p == place::where || p == place::join_on || p == place::group_by || p == place::function_args ||
            p == place::values || p == place::set || p == place::limit || catalog_place(p))
            return fail("42803", std::string("grouping operations are not allowed in ") + place_name(p), f.loc);
        if (f.args.size() > 31)
            return fail("54011", "GROUPING must have fewer than 32 arguments", f.loc);
        if (m_in_aggregate)
            return fail("42803", "aggregate function calls cannot be nested", f.loc);
        auto l = make<bound::list>(bound::kind::grouping);
        l->loc = f.loc;
        for (const auto& a : f.args)
        {
            bound::expr_ptr b;
            if (!expr(*a, sc, p, b))
                return false;
            l->args.push_back(std::move(b));
        }
        l->type = type_ref{types::int4, -1};
        // GROUPING of an outer level's columns is that level's, read here as one of its columns.
        if (const uint16_t level = call_level(l->args))
        {
            bound::expr_ptr twin;
            if (!outer_call(f, sc, level, twin, l->outer_id))
                return false;
            l->levels_up = level;
            out = std::move(l);
            return true;
        }
        sc.q->has_aggregates = true;
        out = std::move(l);
        return true;
    }
    // The expressions Postgres writes as functions but are their own nodes.
    if (f.name.parts.size() == 1 && (name == "coalesce" || name == "nullif" || name == "greatest" || name == "least"))
    {
        const bound::kind k = name == "coalesce" ? bound::kind::coalesce
                              : name == "nullif" ? bound::kind::nullif
                              : name == "greatest" ? bound::kind::greatest
                                                   : bound::kind::least;
        auto l = make<bound::list>(k);
        l->loc = f.loc;
        for (const auto& a : f.args)
        {
            bound::expr_ptr b;
            if (!expr(*a, sc, p, b))
                return false;
            l->args.push_back(std::move(b));
        }
        if (k == bound::kind::nullif && l->args.size() != 2)
            return fail("42883", "function nullif must have two arguments", f.loc);
        std::vector<bound::expr*> es;
        std::vector<bound::expr_ptr*> slots;
        for (auto& a : l->args)
        {
            es.push_back(a.get());
            slots.push_back(&a);
        }
        if (!unify(es, slots, l->type, name == "coalesce" ? "COALESCE" : name == "nullif" ? "NULLIF" : "GREATEST/LEAST",
                   f.loc))
            return false;
        out = std::move(l);
        return true;
    }
    // The arguments are where the call is: round(avg(x), 2) in a select list takes the aggregate, a function in FROM
    // does not.
    std::vector<bound::expr_ptr> args;
    const uint32_t srfs_before = m_srfs;
    for (const auto& a : f.args)
    {
        bound::expr_ptr b;
        if (!expr(*a, sc, p, b))
            return false;
        args.push_back(std::move(b));
    }
    const bool srf_in_args = m_srfs != srfs_before;
    // IS JSON reads text, json, jsonb or bytea, a domain over one, and a string type or a literal as text.
    if (f.name.parts.size() == 2 && name == "socketley_is_json" && args.size() == 2)
    {
        bound::expr_ptr& v = args[0];
        const type_oid t = v->type.oid;
        const type_info* ti = type_of(t);
        if (is_unknown(*v))
        {
            v->type = {types::text, -1};
            note_param(*v);
        }
        // "char" is a string type here but not to Postgres, whose category for it is internal.
        else if (ti && ti->cat == category::string && t != types::text && t != types::char_)
        {
            if (!coerce(v, {types::text, -1}, cast_context::implicit, f.args[0]->loc))
                return false;
        }
        else if (t != types::text && t != types::json && t != types::jsonb && t != types::bytea)
        {
            const oid d = declared_domain(f.args[0].get(), *v, sc.q);
            const std::string tn = d && m_cx.catalog ? format_type(*m_cx.catalog, d, -1, m_cx.search_path)
                                                     : format_type(t, v->type.typmod);
            return fail("42804", "cannot use type " + tn + " in IS JSON predicate", start_of(*f.args[0]));
        }
    }
    // A name CREATE FUNCTION made, which a CALL and a call with named arguments look for before the built-in ones.
    int user_matches = 0;
    const function_desc* const user_fn =
        m_cx.catalog ? find_function(*m_cx.catalog, m_cx.search_path, f.name.parts, nullptr, user_matches) : nullptr;
    const bool named = std::any_of(f.arg_names.begin(), f.arg_names.end(), [](const std::string& n) { return !n.empty(); });
    // Named arguments in the places pg_proc's names give them, the parameters skipped taking their defaults.
    if (named && !calling && !user_fn && !named_args(f, args))
        return false;
    std::vector<type_oid> types_in;
    for (const auto& a : args)
        types_in.push_back(a->type.oid);
    // VARIADIC arr: the array stands for the variadic parameter's arguments, the function found by its element type.
    const bool variadic_array = f.variadic && !args.empty();
    if (variadic_array)
    {
        bound::expr& last = *args.back();
        if (is_unknown(last))
            last.type = {types::text_array, -1};
        const type_info* ti = type_of(last.type.oid);
        if (!ti || ti->cat != category::array)
            return fail("42804", "VARIADIC argument must be an array", last.loc);
        types_in.back() = ti->element;
    }
    // check_srf_call_placement: a select list (ORDER BY's targets with it) and FROM take them, the rest refuses.
    const auto srf_placed = [&]() -> bool {
        if (catalog_place(p))
            return fail("0A000", std::string("set-returning functions are not allowed in ") + place_name(p), f.loc);
        ++m_srfs;
        if (m_in_aggregate)
            return fail("0A000", "aggregate function calls cannot contain set-returning function calls", f.loc);
        switch (p)
        {
        case place::where:
        case place::join_on:
        case place::having:
        case place::limit:
        case place::values:
        case place::set:
        case place::conflict:
        case place::group_by:
        case place::returning:
            return fail("0A000", std::string("set-returning functions are not allowed in ") + place_name(p), f.loc);
        default:
            return true;
        }
    };
    // MySQL's comparisons are the numbers 0 and 1: where no function takes a truth value, it is an INT (SUM(v = 'q')).
    if (m_cx.mysql && !calling && !(named && user_fn) && !variadic_array &&
        std::find(types_in.begin(), types_in.end(), types::bool_) != types_in.end())
    {
        resolved probe;
        db_error pe;
        std::vector<type_oid> as_int = types_in;
        std::replace(as_int.begin(), as_int.end(), types::bool_, types::int4);
        if (!resolve_function(name, types_in, probe, pe) && resolve_function(name, as_int, probe, pe))
        {
            for (bound::expr_ptr& a : args)
                if (a->type.oid == types::bool_ && !coerce(a, {types::int4, -1}, cast_context::explicit_, a->loc ? a->loc : f.loc))
                    return false;
            types_in = std::move(as_int);
        }
    }
    // MySQL reads a number given to a string function as its text: LENGTH(123) is 3, LPAD(5, 3, '0') is '005'.  Where
    // no function takes the numbers as they are, the smallest set of them read as text that one takes is.
    if (m_cx.mysql && !calling && !(named && user_fn) && !variadic_array && !args.empty() && args.size() <= 4)
    {
        resolved probe;
        db_error pe;
        if (!resolve_function(name, types_in, probe, pe))
        {
            std::vector<size_t> nums;
            for (size_t k = 0; k < args.size(); ++k)
                if (const type_info* t = type_of(types_in[k]); t && t->cat == category::numeric)
                    nums.push_back(k);
            std::vector<uint32_t> masks;
            for (uint32_t m = 1; m < (1u << nums.size()); ++m)
                masks.push_back(m);
            std::stable_sort(masks.begin(), masks.end(),
                             [](uint32_t x, uint32_t y) { return std::popcount(x) < std::popcount(y); });
            for (const uint32_t m : masks)
            {
                std::vector<type_oid> as_text = types_in;
                for (size_t b = 0; b < nums.size(); ++b)
                    if (m & (1u << b))
                        as_text[nums[b]] = types::text;
                if (!resolve_function(name, as_text, probe, pe))
                    continue;
                for (size_t b = 0; b < nums.size(); ++b)
                    if ((m & (1u << b)) && !coerce(args[nums[b]], {types::text, -1}, cast_context::explicit_,
                                                   args[nums[b]]->loc ? args[nums[b]]->loc : f.loc))
                        return false;
                types_in = std::move(as_text);
                break;
            }
        }
    }
    // A type's name applied to one literal of no type yet is a cast to that type before any function of the name, as
    // func_get_detail tries the coercion ahead of its candidates: pg_lsn('0/0') reads the text, not a numeric.
    if (!m_cx.mysql && args.size() == 1 && f.name.parts.size() == 1 && !f.agg_star && !calling && !named && !user_fn &&
        !variadic_array && is_unknown(*args[0]))
        if (const type_info* ct = type_by_name(name); ct && ct->cat != category::composite)
        {
            out = std::move(args[0]);
            return coerce(out, {ct->oid, -1}, cast_context::explicit_, f.loc);
        }
    // A range type CREATE TYPE AS RANGE made has constructors under its name and its multirange's, as Postgres makes
    // them with the type: a typed NULL of the range fixes which range the polymorphic helpers build.
    if (m_cx.catalog && !m_cx.mysql && f.name.parts.size() <= 2 && !f.agg_star && !calling && !named && !user_fn &&
        !variadic_array)
    {
        const range_desc* rg = nullptr;
        for (const std::string& sp : f.name.parts.size() == 2 ? std::vector<std::string>{f.name.parts[0]} : m_cx.search_path)
            if (const schema_desc* sd = find_schema(m_cx, sp); sd && (rg = m_cx.catalog->range_type(sd->id, name)))
                break;
        if (rg && name == rg->name && (args.size() == 2 || args.size() == 3))
        {
            register_range_type(*rg);
            std::vector<bound::expr_ptr> ca;
            ca.push_back(typed_constant("", {rg->id, -1}, f.loc, true));
            for (size_t i = 0; i < 2; ++i)
            {
                if (!coerce(args[i], rg->subtype, cast_context::implicit, f.loc))
                    return false;
                ca.push_back(std::move(args[i]));
            }
            if (args.size() == 3 && !coerce(args[2], {types::text, -1}, cast_context::implicit, f.loc))
                return false;
            ca.push_back(args.size() == 3 ? std::move(args[2]) : typed_constant("[)", {types::text, -1}, f.loc));
            return call_of("socketley_range_construct", std::move(ca), f.loc, out);
        }
        if (rg && name == rg->multi_name)
        {
            register_range_type(*rg);
            bound::expr_ptr acc = typed_constant("{}", {rg->multi_id, -1}, f.loc);
            for (bound::expr_ptr& a : args)
            {
                if (!coerce(a, {rg->id, -1}, cast_context::implicit, f.loc))
                    return false;
                std::vector<bound::expr_ptr> two;
                two.push_back(std::move(acc));
                two.push_back(std::move(a));
                if (!call_of("socketley_multirange_add", std::move(two), f.loc, acc))
                    return false;
            }
            out = std::move(acc);
            return true;
        }
    }
    resolved r;
    db_error e;
    const std::string lookup = f.agg_star ? name : name;
    if (calling || (named && user_fn) || !resolve_function(lookup, types_in, r, e) ||
        (variadic_array && (!r.func->variadic || args.size() != r.func->args.size())))
    {
        if (variadic_array && e.message.empty())
            e = db_error{"42883", "function " + name + " with a VARIADIC array argument does not exist"};
        // A type's name applied to one value is a cast to it when no function fits, as func_get_detail finds.
        // A call's signature as Postgres prints it in its messages: the written order, named ones as name => type.
        const auto written = [&] {
            std::string sig;
            for (size_t i = 0; i < args.size(); ++i)
                sig += (i ? ", " : "") + (i < f.arg_names.size() && !f.arg_names[i].empty() ? f.arg_names[i] + " => " : "") +
                       (is_unknown(*args[i]) ? std::string("unknown")
                        : m_cx.catalog ? format_type(*m_cx.catalog, args[i]->type.oid, -1, m_cx.search_path)
                                       : std::string(message_type_name(args[i]->type.oid)));
            return sig;
        };
        if (proc && !user_fn)
            return routine_miss(f, "procedure " + name + "(" + written() + ") does not exist", args.size(), true, false);
        const type_info* ti = args.size() == 1 && f.name.parts.size() == 1 && !f.agg_star && !calling && !named
                                  ? type_by_name(name) : nullptr;
        // f(x) of a composite x is its field f when no function fits, as Postgres' ParseFuncOrColumn projects it.
        if (args.size() == 1 && f.name.parts.size() == 1 && !f.agg_star && !calling && !named &&
            is_row_type(args[0]->type.oid))
        {
            std::vector<std::pair<std::string, type_ref>> fields;
            if (fields_of(*args[0], sc, fields) &&
                std::any_of(fields.begin(), fields.end(), [&](const auto& x) { return x.first == name; }))
                return select_field(std::move(args[0]), name, sc, f.loc, out);
        }
        // A function CREATE FUNCTION made (a procedure for CALL): the one of the name's in the schema that has it
        // first that these arguments reach, implicit casts allowed, the most exact matches first, as
        // func_select_candidate; positional arguments first, then named ones, the parameters left taking defaults.
        if (const function_desc* uf = user_fn)
        {
            if (!proc && uf->result.oid == trigger_type_oid)
                return fail("0A000", "trigger functions can only be called as triggers", f.loc);
            bool after_named = false;
            for (size_t i = 0; i < args.size(); ++i)
            {
                const bool has = i < f.arg_names.size() && !f.arg_names[i].empty();
                if (!has && after_named)
                    return fail("42601", "positional argument cannot follow named argument", f.args[i]->loc);
                after_named |= has;
                for (size_t j = 0; has && j < i; ++j)
                    if (f.arg_names[j] == f.arg_names[i])
                        return fail("42601", "argument name \"" + f.arg_names[i] + "\" used more than once",
                                    f.args[i]->loc);
            }
            // The parameter argument i fills among `params` of `c`: its place, or the one its name names.
            const auto slot_of = [&](const function_desc& c, const std::vector<size_t>& params, size_t i) {
                if (i >= f.arg_names.size() || f.arg_names[i].empty())
                    return std::min(i, params.size() - 1);
                for (size_t j = 0; j < params.size(); ++j)
                    if (c.args[params[j]].name == f.arg_names[i])
                        return j;
                return params.size();
            };
            const function_desc* pick = nullptr;
            const function_desc* other = nullptr;   // one of the name the call cannot reach
            std::vector<int> pick_slot;
            std::vector<size_t> pick_params;
            bool pick_spread = false;
            // The polymorphic parameters' binding of the pick: the any family's element type and the anycompatible
            // family's common type, 0 where no argument decides it.
            type_oid pick_elem = 0, pick_compat = 0;
            int best = -1, ties = 0, callable = 0;
            for (const function_desc& c : m_cx.catalog->functions())
            {
                if (c.schema != uf->schema || c.name != uf->name)
                    continue;
                if (proc ? !c.procedure : c.procedure)
                {
                    other = other ? other : &c;
                    continue;
                }
                ++callable;
                // The parameters a call names: the inputs, and for CALL the OUT ones too.
                std::vector<size_t> params;
                for (size_t j = 0; j < c.args.size(); ++j)
                    if (c.args[j].mode == 'i' || c.args[j].mode == 'b' || c.args[j].mode == 'v' ||
                        (proc && c.args[j].mode == 'o'))
                        params.push_back(j);
                const bool ends_variadic = !params.empty() && c.args[params.back()].mode == 'v';
                if (variadic_array && !ends_variadic)
                    continue;
                if (params.empty() && !args.empty())
                    continue;
                // f(a, b, c) spreads over a VARIADIC parameter, each value one of its array's elements.
                const bool spread = !variadic_array && !named && ends_variadic && args.size() >= params.size();
                std::vector<int> slot(params.size(), -1);
                bool fits = spread || args.size() <= params.size();
                for (size_t i = 0; fits && i < args.size(); ++i)
                {
                    const size_t at = slot_of(c, params, i);
                    fits = at < params.size() && (slot[at] < 0 || (spread && at + 1 == params.size()));
                    if (fits && slot[at] < 0)
                        slot[at] = static_cast<int>(i);
                }
                for (size_t j = 0; fits && j < params.size(); ++j)
                    fits = slot[j] >= 0 || c.args[params[j]].default_sql;
                int exact = 0;
                type_oid elem = 0, compat = 0;
                std::vector<type_oid> compat_in;
                for (size_t i = 0; fits && i < args.size(); ++i)
                {
                    const size_t at = slot_of(c, params, i);
                    const type_ref pt = c.args[params[at]].type;
                    const type_info* vt = spread && at + 1 == params.size() ? type_of(pt.oid) : nullptr;
                    const type_oid want = !vt ? pt.oid
                                          : pt.oid == types::anyarray ? types::anyelement
                                          : pt.oid == types::anycompatiblearray ? types::anycompatible
                                                                                : vt->element;
                    if (polymorphic_any(want) || polymorphic_compatible(want))
                    {
                        // A polymorphic parameter binds its family to the argument's type, an unknown literal
                        // taking the type the others decide.
                        if (is_unknown(*args[i]))
                            continue;
                        type_oid t = args[i]->type.oid;
                        const type_info* ti = type_of(t);
                        const bool is_array = ti && ti->cat == category::array;
                        if (want == types::anyarray || want == types::anycompatiblearray)
                            fits = is_array, t = is_array ? ti->element : 0;
                        else if (want == types::anynonarray || want == types::anycompatiblenonarray)
                            fits = !is_array;
                        else if (want == types::anyenum)
                            fits = ti && ti->cat == category::enumeration;
                        if (fits && polymorphic_any(want))
                            fits = !elem || elem == t, elem = t;
                        else if (fits)
                            compat_in.push_back(t);
                        continue;
                    }
                    // A row goes to a parameter of a composite type, as Postgres coerces a record to one.
                    if (args[i]->type.oid == types::record && composite_of(want))
                        continue;
                    // An unknown literal is text's first, as the string category's preferred type.
                    exact += args[i]->type.oid == want || (is_unknown(*args[i]) && want == types::text);
                    fits = want && (args[i]->type.oid == want || is_unknown(*args[i]) ||
                                    can_coerce(args[i]->type.oid, want, cast_context::implicit));
                }
                if (fits && !compat_in.empty())
                {
                    db_error ce;
                    fits = common_type(compat_in, "anycompatible", compat, ce);
                }
                if (!fits)
                    continue;
                if (exact > best)
                {
                    pick = &c, best = exact, ties = 0;
                    pick_slot = std::move(slot), pick_params = std::move(params), pick_spread = spread;
                    pick_elem = elem, pick_compat = compat;
                }
                else if (exact == best)
                    ++ties;
            }
            const std::string what = proc ? "procedure" : "function";
            if (!callable && other && other->procedure != proc)
                return proc ? fail("42809", uf->name + "(" + written() + ") is not a procedure", f.loc,
                                      "To call a function, use SELECT.")
                               : fail("42809", uf->name + "(" + written() + ") is a procedure", f.loc,
                                      "To call a procedure, use CALL.");
            if (!callable || ties || !pick)
            {
                const bool not_unique = callable && ties;
                return routine_miss(f, what + " " + uf->name + "(" + written() +
                                           (not_unique ? ") is not unique" : ") does not exist"),
                                    args.size(), proc, not_unique);
            }
            // A spread VARIADIC parameter gathers the arguments from its place on.
            const size_t last = pick_params.empty() ? 0 : pick_params.size() - 1;
            // A polymorphic type made the one this call binds it to.
            bool undecided = false;
            const auto concrete = [&](type_ref t) -> type_ref {
                if (!polymorphic_any(t.oid) && !polymorphic_compatible(t.oid))
                    return t;
                const type_oid e = polymorphic_any(t.oid) ? pick_elem : pick_compat ? pick_compat : types::text;
                undecided |= !e;
                const type_info* ei = type_of(e);
                if (t.oid == types::anyarray || t.oid == types::anycompatiblearray)
                    return {ei ? ei->array : 0, -1};
                return {e, -1};
            };
            for (const size_t j : pick_params)
                concrete(pick->args[j].type);
            if (undecided)
                return fail("42804", "could not determine polymorphic type because input has type unknown", f.loc);
            // Each parameter's value as SQL cast to its type, which CALL's session evaluates in a query and a call of
            // a function in LANGUAGE sql or plpgsql binds again as its frame.
            const auto args_sql = [&](std::vector<std::string>& sql, std::vector<type_ref>& types) {
                for (size_t j = 0; j < pick_params.size(); ++j)
                {
                    const function_desc::arg& a = pick->args[pick_params[j]];
                    const type_ref at = concrete(a.type);
                    const std::string type = format_type(*m_cx.catalog, at.oid, at.typmod, m_cx.search_path);
                    std::string v;
                    if (pick_spread && j == last)
                    {
                        v = "ARRAY[";
                        for (size_t i = last; i < f.args.size(); ++i)
                            v += (i > last ? ", " : "") + ast::to_sql(*f.args[i]);
                        v += "]";
                    }
                    else
                        v = pick_slot[j] >= 0 ? ast::to_sql(*f.args[static_cast<size_t>(pick_slot[j])]) : *a.default_sql;
                    sql.push_back("CAST((" + v + ") AS " + type + ")");
                    types.push_back(at);
                }
            };
            if (calling)
            {
                calling->func = pick;
                calling->result = concrete(pick->result);
                calling->args_sql.clear();
                std::vector<type_ref> types;
                args_sql(calling->args_sql, types);
                out = typed_constant("", {types::text, -1}, f.loc, true);
                return true;
            }
            if (!pick->lua())
            {
                if (pick->returns_set && !srf_placed())
                    return false;
                std::vector<std::string> sql;
                std::vector<type_ref> types;
                args_sql(sql, types);
                return routine_call(*routine_info(*pick)->routine, concrete(pick->result), sql, types, sc, p, f.loc,
                                    out);
            }
            std::vector<bound::expr_ptr> in;
            for (size_t j = 0; j < pick_params.size(); ++j)
            {
                function_desc::arg a = pick->args[pick_params[j]];
                a.type = concrete(a.type);
                if (pick_spread && j == last)
                {
                    auto arr = make<bound::list>(bound::kind::array);
                    arr->loc = f.loc;
                    const type_info* at = type_of(a.type.oid);
                    for (size_t k = last; k < args.size(); ++k)
                    {
                        if (!coerce(args[k], {at->element, -1}, cast_context::implicit, f.loc))
                            return false;
                        arr->args.push_back(std::move(args[k]));
                    }
                    arr->type = {a.type.oid, -1};
                    in.push_back(std::move(arr));
                    continue;
                }
                bound::expr_ptr v;
                if (pick_slot[j] >= 0)
                {
                    v = std::move(args[static_cast<size_t>(pick_slot[j])]);
                    if (!coerce(v, a.type, cast_context::implicit, f.loc))
                        return false;
                }
                else if (!bind_expression(*a.default_sql, nullptr, m_cx, a.type, v, m_err,
                                          expression_kind::column_default))
                    return false;
                in.push_back(std::move(v));
            }
            args = std::move(in);
            const func_info* fi = routine_info(*pick);
            if (fi->set_returning && !srf_placed())
                return false;
            if (fi->vol != volatility::immutable && (p == place::index_expression || p == place::index_predicate || p == place::partition_expression))
                return fail("42P17", std::string("functions in ") + catalog_place(p) + " must be marked IMMUTABLE", 0);
            if (fi->vol != volatility::immutable && p == place::generated)
                return fail("42P17", "generation expression is not immutable", 0);
            m_volatile_calls += fi->vol == volatility::volatile_;
            auto c = make<bound::call>();
            c->func = fi;
            c->args = std::move(args);
            c->type = concrete(pick->result);
            c->loc = f.loc;
            out = std::move(c);
            return true;
        }
        // A record goes to a string type through its text form, which a call's syntax does not take for a cast.
        const bool record_to_string = ti && ti->cat == category::string && is_row_type(args[0]->type.oid);
        if (ti && !record_to_string &&
            (is_unknown(*args[0]) || can_coerce(args[0]->type.oid, ti->oid, cast_context::explicit_)))
        {
            out = std::move(args[0]);
            return coerce(out, {ti->oid, -1}, cast_context::explicit_, f.loc);
        }
        if (e.sqlstate.empty() || e.sqlstate == "42883" || e.sqlstate == "42725")
            return routine_miss(f, e.message, args.size(), false, e.sqlstate == "42725");
        return fail(e.sqlstate, e.message, f.loc);
    }
    for (size_t i = 0; i < args.size(); ++i)
    {
        const type_oid want = i < r.args.size() ? r.args[i] : i < r.func->args.size() ? r.func->args[i] : args[i]->type.oid;
        if (variadic_array && i + 1 == args.size())
        {
            // The array becomes an array of the parameter's element type, when that is a type of its own.
            const type_info* wt = type_of(want);
            if (want != types::any && want != types::anyelement && wt && wt->array &&
                !coerce(args[i], {wt->array, -1}, cast_context::implicit, args[i]->loc))
                return false;
            continue;
        }
        if (is_unknown(*args[i]) && want != types::any && want != types::anyelement && want != types::anyarray)
        {
            args[i]->type = {want, -1};
            note_param(*args[i]);
            // currval('s') reads its argument as regclass: the name is the sequence's OID from here on.
            if (want == types::regclass && args[i]->k == bound::kind::constant &&
                !static_cast<bound::constant&>(*args[i]).null &&
                !regclass_oid(static_cast<bound::constant&>(*args[i]).text, args[i]->loc))
                return false;
        }
        else if (i < r.casts.size() && r.casts[i])
        {
            auto k = make<bound::cast>();
            k->how = r.casts[i];
            k->type = {r.casts[i]->to, -1};
            k->loc = args[i]->loc;
            k->arg = std::move(args[i]);
            args[i] = std::move(k);
        }
    }
    if (f.over && !r.func->window && !r.func->agg)
        return fail("42809", "OVER specified, but " + name + " is not a window function nor an aggregate function",
                    f.loc);
    if (f.null_treatment != ast::func_call::nulls::unsaid && !r.func->window)
        return fail("42809", r.func->agg ? std::string("aggregate functions do not accept RESPECT/IGNORE NULLS")
                                         : "RESPECT/IGNORE NULLS specified, but " + name + " is not a window function",
                    f.loc);
    if (f.over)
    {
        if (p != place::target && p != place::order_by)
            return fail("42P20", std::string("window functions are not allowed in ") + place_name(p), f.loc);
        if (srf_in_args)
            return fail("0A000", "window function calls cannot contain set-returning function calls", f.loc);
        auto w = make<bound::window>();
        w->func = r.func;
        w->args = std::move(args);
        w->star = f.agg_star;
        w->type = r.result;
        w->loc = f.loc;
        w->nulls = static_cast<uint8_t>(f.null_treatment);
        if (f.filter && !expr(*f.filter, sc, p, w->filter))
            return false;
        // The window clause is added by the query's binding (db_bind.cpp), which owns the clause list.
        w->clause = static_cast<uint16_t>(m_pending_windows.size());
        m_pending_windows.push_back(f.over.get());
        sc.q->has_windows = true;
        out = std::move(w);
        return true;
    }
    if (r.func->window && !r.func->agg)
    {
        std::string full;
        for (const std::string& part : f.name.parts)
            full += (full.empty() ? "" : ".") + part;
        return fail("42809", "window function " + full + " requires an OVER clause", f.loc);
    }
    if (r.func->agg)
    {
        // An aggregate of an outer level's columns alone is that level's, read here as one of its columns.
        if (const uint16_t level = call_level(args); level && !m_in_aggregate)
        {
            auto a = make<bound::aggregate>();
            a->func = r.func;
            a->args = std::move(args);
            a->star = f.agg_star;
            a->distinct = f.agg_distinct;
            a->type = r.result;
            a->loc = f.loc;
            bound::expr_ptr twin;
            if (!outer_call(f, sc, level, twin, a->outer_id))
                return false;
            a->levels_up = level;
            out = std::move(a);
            return true;
        }
        if (p == place::where || p == place::join_on || p == place::group_by || p == place::function_args ||
            p == place::values || p == place::set || p == place::limit || catalog_place(p))
            return fail("42803", std::string("aggregate functions are not allowed in ") + place_name(p), f.loc);
        if (m_in_aggregate)
            return fail("42803", "aggregate function calls cannot be nested", f.loc);
        if (srf_in_args)
            return fail("0A000", "aggregate function calls cannot contain set-returning function calls", f.loc);
        // GROUPING is of the aggregate's level, as Postgres counts it.
        const bound::expr* grouping_in = nullptr;
        const std::function<void(const bound::expr&)> find = [&](const bound::expr& x) {
            if (x.k == bound::kind::grouping && !grouping_in)
                grouping_in = &x;
            detail::each_child(x, find);
        };
        for (const auto& x : args)
            find(*x);
        if (grouping_in)
            return fail("42803", "aggregate function calls cannot be nested", grouping_in->loc);
        auto a = make<bound::aggregate>();
        a->func = r.func;
        a->args = std::move(args);
        a->star = f.agg_star;
        a->distinct = f.agg_distinct;
        a->type = r.result;
        a->loc = f.loc;
        // A text result keeps its input's collation, as Postgres' aggregates do.
        if (collatable(a->type.oid) && !a->args.empty() && collatable(a->args[0]->type.oid))
            a->type.coll = a->args[0]->type.coll;
        // MySQL shows AVG of an exact number with four digits past its scale, SUM with its scale.
        if (m_cx.mysql && a->type.oid == types::numeric && a->args.size() == 1 &&
            (r.func->name == "avg" || r.func->name == "sum"))
            if (const int s = my_scale(*a->args[0]); s >= 0)
                a->type.typmod = my_decimals(r.func->name == "avg" ? s + 4 : s);
        // A DOUBLE's decimals: SUM, MIN and MAX keep them, AVG adds four.
        if (m_cx.mysql && a->type.oid == types::float8 && a->args.size() == 1 &&
            (r.func->name == "avg" || r.func->name == "sum" || r.func->name == "min" || r.func->name == "max"))
            if (const int s = my_scale(*a->args[0]); s >= 0)
                a->type.typmod = my_float_decimals(r.func->name == "avg" ? s + 4 : s);
        m_in_aggregate = true;
        if (f.filter && (!expr(*f.filter, sc, place::having, a->filter) || !boolean(a->filter, "FILTER", f.loc)))
            return m_in_aggregate = false, false;
        for (const ast::sort_by& o : f.agg_order)
        {
            bound::expr_ptr k;
            if (!expr(*o.e, sc, place::having, k))
                return m_in_aggregate = false, false;
            a->order.emplace_back(std::move(k), o.d == ast::sort_by::dir::desc);
            a->order_nulls_first.push_back(o.n == ast::sort_by::nulls::none ? o.d == ast::sort_by::dir::desc
                                                                            : o.n == ast::sort_by::nulls::first);
        }
        m_in_aggregate = false;
        a->index = static_cast<uint16_t>(sc.q->aggregates.size());
        sc.q->aggregates.push_back(a.get());
        sc.q->has_aggregates = true;
        out = std::move(a);
        return true;
    }
    if (f.agg_star || f.agg_distinct || !f.agg_order.empty() || f.filter)
        return fail("42809", name + " is not an aggregate function", f.loc);
    if (r.func->set_returning && !srf_placed())
        return false;
    // An index's and a generated column's expressions give the same value for the same row, ever.
    if (r.func->vol != volatility::immutable && (p == place::index_expression || p == place::index_predicate || p == place::partition_expression))
        return fail("42P17", std::string("functions in ") + catalog_place(p) + " must be marked IMMUTABLE", 0);
    if (r.func->vol != volatility::immutable && p == place::generated)
        return fail("42P17", "generation expression is not immutable", 0);
    m_volatile_calls += r.func->vol == volatility::volatile_;
    auto c = make<bound::call>();
    c->func = r.func;
    c->args = std::move(args);
    c->variadic_array = variadic_array;
    c->type = r.result;
    c->loc = f.loc;
    // A value not read from a column was never stored, so Postgres finds it not compressed.
    if (r.func->name == "pg_column_compression" && c->args.size() == 1 && c->args[0]->k != bound::kind::column)
    {
        out = typed_constant({}, c->type, f.loc, true);
        return true;
    }
    if (r.func->name == "pg_typeof" && f.args.size() == 1 && c->args.size() == 1)
        c->arg_domain = declared_domain(f.args[0].get(), *c->args[0], sc.q);
    if (r.func->name.find("_populate_record") != std::string::npos && !c->args.empty() &&
        !populate_domains(f.args[0].get(), *c, sc, f.loc))
        return false;
    // MySQL's PI() shows six decimals, and ABS keeps its argument's.
    if (m_cx.mysql && c->type.oid == types::float8 && (r.func->name == "pi" || r.func->name == "abs"))
        c->type.typmod = r.func->name == "pi" ? 6 : my_float_decimals(c->args.empty() ? -1 : my_scale(*c->args[0]));
    out = std::move(c);
    return true;
}

bool binder::expr(const ast::expr& e, scope& sc, place p, bound::expr_ptr& out)
{
    using K = ast::expr_kind;
    switch (e.kind)
    {
    case K::column:
        return column_ref(static_cast<const ast::column_ref&>(e), sc, p, out);
    case K::constant:
    {
        const auto& c = static_cast<const ast::constant&>(e);
        switch (c.t)
        {
        case ast::constant::type::integer:
            out = typed_constant(c.value, {integer_type(c.value), -1}, e.loc);
            return true;
        case ast::constant::type::numeric:
            out = typed_constant(c.value, {types::numeric, -1}, e.loc);
            return true;
        case ast::constant::type::string:
            out = typed_constant(c.value, {types::unknown, -1}, e.loc);
            return true;
        case ast::constant::type::boolean:
            out = typed_constant(c.value, {types::bool_, -1}, e.loc);
            return true;
        case ast::constant::type::null:
            out = typed_constant({}, {types::unknown, -1}, e.loc, true);
            return true;
        case ast::constant::type::bit_string:
            out = typed_constant(c.value, {types::bit, -1}, e.loc);
            return true;
        }
        return false;
    }
    case K::param:
    {
        const auto& pr = static_cast<const ast::param_ref&>(e);
        if (pr.number < 1 || pr.number > 65535)
            return fail("42P02", "there is no parameter $" + std::to_string(pr.number), e.loc);
        // In a function's body, $n is its n-th argument: a column of the frame some levels out.
        if (m_param_frame)
        {
            uint16_t level = 0;
            const scope* s = &sc;
            for (; s && s != m_param_frame; s = s->outer)
                ++level;
            if (s)
            {
                if (static_cast<size_t>(pr.number) > m_param_count)
                    return fail("42P02", "there is no parameter $" + std::to_string(pr.number), e.loc);
                out = column_of(*s->q, 0, static_cast<uint16_t>(pr.number), level, e.loc);
                return true;
            }
        }
        if (static_cast<size_t>(pr.number) > m_params.size())
            m_params.resize(static_cast<size_t>(pr.number), {types::unknown, -1});
        auto b = make<bound::param>();
        b->number = pr.number;
        b->loc = e.loc;
        const size_t i = static_cast<size_t>(pr.number) - 1;
        // A parameter declared as a domain is its base type, its value held to the domain's constraints.
        const domain_desc* d = i < m_cx.param_types.size() && m_cx.param_types[i] && m_cx.catalog
                                   ? m_cx.catalog->domain(m_cx.param_types[i])
                                   : nullptr;
        if (i < m_cx.param_types.size() && m_cx.param_types[i] && m_params[i].oid == types::unknown)
            m_params[i] = d ? d->base : type_ref{m_cx.param_types[i], -1};
        b->type = m_params[i];
        out = std::move(b);
        return !d || domain_cast(out, d->id, false, e.loc);
    }
    case K::op:
    {
        const auto& o = static_cast<const ast::op_expr&>(e);
        if (o.left && o.left->kind == K::row && o.right->kind == K::row)
            return row_compare(o.op, static_cast<const ast::list_expr&>(*o.left),
                               static_cast<const ast::list_expr&>(*o.right), sc, p, e.loc, out);
        bound::expr_ptr l, r;
        if (o.left && !expr(*o.left, sc, p, l))
            return false;
        if (!expr(*o.right, sc, p, r))
            return false;
        if (m_cx.catalog && m_cx.catalog->has_operator(o.op))
        {
            bool used = false;
            if (!user_operator(o, l.get(), *r, sc, p, used, out))
                return false;
            if (used)
                return true;
        }
        // Two whole rows (t.* = excluded.*) compare as Postgres' record_eq: field by field, NULL equal to NULL.
        const bool ne = o.op == "<>" || o.op == "!=";
        const auto same_fields = [&] {
            const auto& la = static_cast<bound::list&>(*l).args;
            const auto& ra = static_cast<bound::list&>(*r).args;
            if (la.size() != ra.size() || la.empty())
                return false;
            for (size_t i = 0; i < la.size(); ++i)
                if (la[i]->type.oid != ra[i]->type.oid)
                    return false;
            return true;
        };
        if (l && l->k == bound::kind::row && r->k == bound::kind::row && (o.op == "=" || ne) && same_fields())
        {
            auto& la = static_cast<bound::list&>(*l).args;
            auto& ra = static_cast<bound::list&>(*r).args;
            auto all = make<bound::list>(ne ? bound::kind::or_ : bound::kind::and_);
            all->type = {types::bool_, -1};
            all->loc = e.loc;
            for (size_t i = 0; i < la.size(); ++i)
            {
                bound::expr_ptr eq;
                if (!op("=", std::move(la[i]), std::move(ra[i]), e.loc, eq))
                    return false;
                auto& call = static_cast<bound::call&>(*eq);
                auto x = make<bound::test>(bound::kind::distinct);
                x->loc = e.loc;
                x->negated = !ne;
                x->type = {types::bool_, -1};
                x->arg = std::move(call.args[0]);
                x->other = std::move(call.args[1]);
                x->cmp = call.func;
                all->args.push_back(std::move(x));
            }
            out = std::move(all);
            return true;
        }
        return op(o.op, std::move(l), std::move(r), e.loc, out);
    }
    case K::and_:
    case K::or_:
    case K::not_:
    {
        const auto& b = static_cast<const ast::bool_expr&>(e);
        auto l = make<bound::list>(e.kind == K::and_ ? bound::kind::and_ : e.kind == K::or_ ? bound::kind::or_
                                                                                             : bound::kind::not_);
        l->type = {types::bool_, -1};
        l->loc = e.loc;
        const char* what = e.kind == K::and_ ? "AND" : e.kind == K::or_ ? "OR" : "NOT";
        for (const auto& a : b.args)
        {
            bound::expr_ptr x;
            if (!expr(*a, sc, p, x) || !boolean(x, what, a->loc))
                return false;
            l->args.push_back(std::move(x));
        }
        out = std::move(l);
        return true;
    }
    case K::func:
        return func(static_cast<const ast::func_call&>(e), sc, p, out);
    case K::cast:
    {
        const auto& c = static_cast<const ast::cast_expr&>(e);
        type_ref t;
        oid dom = 0, array_dom = 0;
        if (!type_of_name(c.type, t, &dom, &array_dom))
            return false;
        // ARRAY[...]::t[] casts each element to t, as Postgres' transformTypeCast passes the type down (one level).
        const type_info* tt = type_of(t.oid);
        if (c.arg->kind == K::array && tt && tt->element)
        {
            const auto& l = static_cast<const ast::list_expr&>(*c.arg);
            if (std::none_of(l.items.begin(), l.items.end(), [](const ast::expr_ptr& x) { return x->kind == K::array; }))
            {
                auto a = make<bound::list>(bound::kind::array);
                a->loc = c.arg->loc;
                for (const auto& x : l.items)
                {
                    bound::expr_ptr b;
                    if (!expr(*x, sc, p, b) || !coerce(b, {tt->element, t.typmod}, cast_context::explicit_, x->loc))
                        return false;
                    a->args.push_back(std::move(b));
                }
                a->type = {t.oid, -1};
                out = std::move(a);
                return coerce(out, t, cast_context::explicit_, e.loc) &&
                       (!array_dom || domain_cast(out, array_dom, true, e.loc));
            }
        }
        if (!expr(*c.arg, sc, p, out))
            return false;
        const bool literal = out->k == bound::kind::constant && out->type.oid == types::unknown;
        // A cast whose function is in sql or plpgsql is a call of it, bound again over the argument as written.
        if (m_cx.catalog && !m_cx.catalog->casts().empty() && !literal)
            if (const cast_desc* uc = m_cx.catalog->cast(out->type.oid, t.oid); uc && uc->method == 'f')
                if (const function_desc* f = m_cx.catalog->function(uc->function); f && !f->lua())
                {
                    const std::vector<type_oid> sig = f->signature();
                    std::string text = "SELECT " + function_sql(f->id) + "(CAST((" + ast::to_sql(*c.arg) + ") AS " +
                                       format_type(*m_cx.catalog, sig[0], -1, m_cx.search_path) + ")";
                    if (sig.size() > 1)
                        text += ", " + std::to_string(t.typmod);
                    if (sig.size() > 2)
                        text += ", true";
                    if (!bind_rewritten(text + ")", sc, p, e.loc, out))
                        return false;
                    if (out->type.oid != t.oid)
                        out->type = {t.oid, -1};
                }
        if (!coerce(out, t, cast_context::explicit_, e.loc))
            return false;
        const domain_desc* dd = dom && m_cx.catalog ? m_cx.catalog->domain(dom) : nullptr;
        return !(dom || array_dom) ||
               domain_cast(out, dom ? dom : array_dom, !dom, e.loc,
                           literal && (!dom || (dd && dd->base_domain)) ? c.arg->loc + 1 : 0);
    }
    case K::case_:
    {
        const auto& c = static_cast<const ast::case_expr&>(e);
        auto k = make<bound::case_>();
        k->loc = e.loc;
        for (const auto& [w, t] : c.whens)
        {
            bound::expr_ptr cond, res;
            if (!expr(*w, sc, p, cond))
                return false;
            // A simple CASE compares a binding of its argument per WHEN; none is thrown away, since an aggregate,
            // window or sublink in it is registered with the query by address.
            if (c.arg)
            {
                bound::expr_ptr copy;
                if (!expr(*c.arg, sc, p, copy) || !op("=", std::move(copy), std::move(cond), w->loc, cond))
                    return false;
            }
            if (!boolean(cond, "CASE/WHEN", w->loc) || !expr(*t, sc, p, res))
                return false;
            k->whens.emplace_back(std::move(cond), std::move(res));
        }
        if (c.otherwise && !expr(*c.otherwise, sc, p, k->otherwise))
            return false;
        std::vector<bound::expr*> es;
        std::vector<bound::expr_ptr*> slots;
        for (auto& [w, r] : k->whens)
        {
            es.push_back(r.get());
            slots.push_back(&r);
        }
        if (k->otherwise)
        {
            es.push_back(k->otherwise.get());
            slots.push_back(&k->otherwise);
        }
        if (!unify(es, slots, k->type, "CASE", e.loc))
            return false;
        out = std::move(k);
        return true;
    }
    case K::sublink:
        return sublink(static_cast<const ast::sublink_expr&>(e), sc, p, out);
    case K::in_list:
    {
        const auto& in = static_cast<const ast::in_expr&>(e);
        if (in.arg->kind == K::row)
        {
            // (a, b) IN ((x, y), ...) is a row equality per item, ORed; NOT IN is their <>, ANDed.
            auto any = make<bound::list>(in.negated ? bound::kind::and_ : bound::kind::or_);
            any->type = {types::bool_, -1};
            any->loc = e.loc;
            for (const auto& x : in.list)
            {
                if (x->kind != K::row)
                    return fail("42883", std::string("operator does not exist: record ") + (in.negated ? "<>" : "=") +
                                             " " + "record", x->loc);
                bound::expr_ptr c;
                if (!row_compare(in.negated ? "<>" : "=", static_cast<const ast::list_expr&>(*in.arg),
                                 static_cast<const ast::list_expr&>(*x), sc, p, x->loc, c))
                    return false;
                any->args.push_back(std::move(c));
            }
            out = std::move(any);
            return true;
        }
        auto q = make<bound::quantified>(bound::kind::in_list);
        q->loc = e.loc;
        q->all = in.negated;
        if (!expr(*in.arg, sc, p, q->left))
            return false;
        for (const auto& x : in.list)
        {
            bound::expr_ptr b;
            if (!expr(*x, sc, p, b))
                return false;
            q->items.push_back(std::move(b));
        }
        std::vector<bound::expr*> es{q->left.get()};
        std::vector<bound::expr_ptr*> slots{&q->left};
        for (auto& x : q->items)
        {
            es.push_back(x.get());
            slots.push_back(&x);
        }
        // Records of several types compare one by one, each by record_eq, as Postgres' transformAExprIn falls back.
        if (is_row_type(q->left->type.oid) &&
            std::any_of(q->items.begin(), q->items.end(), [&](const bound::expr_ptr& x) {
                return x->type.oid != q->left->type.oid && is_row_type(x->type.oid);
            }))
        {
            auto any = make<bound::list>(in.negated ? bound::kind::and_ : bound::kind::or_);
            any->type = {types::bool_, -1};
            any->loc = e.loc;
            for (auto& x : q->items)
            {
                bound::expr_ptr c;
                if (!op(in.negated ? "<>" : "=", clone_shifted(*q->left, 0), std::move(x), e.loc, c))
                    return false;
                any->args.push_back(std::move(c));
            }
            out = std::move(any);
            return true;
        }
        type_ref t;
        if (!unify(es, slots, t, "IN", e.loc))
            return false;
        resolved r;
        db_error err;
        if (!resolve_operator(in.negated ? "<>" : "=", t.oid, t.oid, r, err))
            return fail("42883", err.message, e.loc);
        q->cmp = r.func;
        q->op = in.negated ? "<>" : "=";
        q->type = {types::bool_, -1};
        out = std::move(q);
        return true;
    }
    case K::between:
    {
        const auto& b = static_cast<const ast::between_expr&>(e);
        // a BETWEEN x AND y is a >= x AND a <= y; SYMMETRIC tries both orders; NOT negates the whole.
        const auto range = [&](const ast::expr& lo, const ast::expr& hi, bound::expr_ptr& r) {
            bound::expr_ptr a1, a2, l, h, ge, le;
            if (!expr(*b.arg, sc, p, a1) || !expr(*b.arg, sc, p, a2) || !expr(lo, sc, p, l) || !expr(hi, sc, p, h))
                return false;
            if (!op(">=", std::move(a1), std::move(l), e.loc, ge) || !op("<=", std::move(a2), std::move(h), e.loc, le))
                return false;
            auto a = make<bound::list>(bound::kind::and_);
            a->type = {types::bool_, -1};
            a->loc = e.loc;
            a->args.push_back(std::move(ge));
            a->args.push_back(std::move(le));
            r = std::move(a);
            return true;
        };
        bound::expr_ptr r;
        if (!range(*b.low, *b.high, r))
            return false;
        if (b.symmetric)
        {
            bound::expr_ptr r2;
            if (!range(*b.high, *b.low, r2))
                return false;
            auto o = make<bound::list>(bound::kind::or_);
            o->type = {types::bool_, -1};
            o->loc = e.loc;
            o->args.push_back(std::move(r));
            o->args.push_back(std::move(r2));
            r = std::move(o);
        }
        if (b.negated)
        {
            auto n = make<bound::list>(bound::kind::not_);
            n->type = {types::bool_, -1};
            n->loc = e.loc;
            n->args.push_back(std::move(r));
            r = std::move(n);
        }
        out = std::move(r);
        return true;
    }
    case K::null_test:
    case K::bool_test:
    {
        const auto& t = static_cast<const ast::test_expr&>(e);
        auto x = make<bound::test>(e.kind == K::null_test ? bound::kind::null_test : bound::kind::bool_test);
        x->loc = e.loc;
        x->negated = t.negated;
        x->w = static_cast<bound::test::what>(t.w);
        x->type = {types::bool_, -1};
        if (!expr(*t.arg, sc, p, x->arg))
            return false;
        if (e.kind == K::bool_test && !boolean(x->arg, "IS TRUE", e.loc))
            return false;
        if (e.kind == K::null_test && x->arg->k == bound::kind::row)
        {
            // A row IS [NOT] NULL where every field is [not] NULL.
            auto& r = static_cast<bound::list&>(*x->arg);
            auto all = make<bound::list>(bound::kind::and_);
            all->loc = e.loc;
            all->type = {types::bool_, -1};
            for (bound::expr_ptr& f : r.args)
            {
                auto one = make<bound::test>(bound::kind::null_test);
                one->loc = e.loc;
                one->negated = t.negated;
                one->w = x->w;
                one->type = {types::bool_, -1};
                one->arg = std::move(f);
                all->args.push_back(std::move(one));
            }
            if (all->args.empty())
                out = typed_constant("t", {types::bool_, -1}, e.loc);   // ROW() is both NULL and NOT NULL
            else if (all->args.size() == 1)
                out = std::move(all->args[0]);
            else
                out = std::move(all);
            return true;
        }
        out = std::move(x);
        return true;
    }
    case K::distinct:
    {
        const auto& d = static_cast<const ast::distinct_expr&>(e);
        bound::expr_ptr l, r, eq;
        if (!expr(*d.left, sc, p, l) || !expr(*d.right, sc, p, r))
            return false;
        // The = it is decided by, resolved like a comparison; the node keeps the sides and the function.
        if (!op("=", std::move(l), std::move(r), e.loc, eq))
            return false;
        auto& call = static_cast<bound::call&>(*eq);
        auto x = make<bound::test>(bound::kind::distinct);
        x->loc = e.loc;
        x->negated = d.negated;
        x->type = {types::bool_, -1};
        x->arg = std::move(call.args[0]);
        x->other = std::move(call.args[1]);
        x->cmp = call.func;
        out = std::move(x);
        return true;
    }
    case K::like:
    {
        const auto& l = static_cast<const ast::like_expr&>(e);
        bound::expr_ptr a, pat;
        if (!expr(*l.arg, sc, p, a) || !expr(*l.pattern, sc, p, pat))
            return false;
        if (l.escape)
        {
            // LIKE ... ESCAPE x is like(a, like_escape(pattern, x)).
            bound::expr_ptr esc;
            if (!expr(*l.escape, sc, p, esc))
                return false;
            std::vector<bound::expr_ptr> args;
            args.push_back(std::move(pat));
            args.push_back(std::move(esc));
            resolved r;
            db_error err;
            std::vector<type_oid> ts{args[0]->type.oid, args[1]->type.oid};
            if (!resolve_function(l.t == ast::like_expr::type::similar ? "similar_to_escape" : "like_escape", ts, r, err))
                return fail("42883", err.message, e.loc);
            auto c = make<bound::call>();
            c->func = r.func;
            for (auto& x : args)
            {
                if (is_unknown(*x))
                    x->type = {types::text, -1};
                c->args.push_back(std::move(x));
            }
            c->type = r.result;
            c->loc = e.loc;
            pat = std::move(c);
        }
        else if (l.t == ast::like_expr::type::similar)
        {
            std::vector<type_oid> ts{is_unknown(*pat) ? types::text : pat->type.oid};
            resolved r;
            db_error err;
            if (!resolve_function("similar_to_escape", ts, r, err))
                return fail("42883", err.message, e.loc);
            auto c = make<bound::call>();
            c->func = r.func;
            if (is_unknown(*pat))
                pat->type = {types::text, -1};
            c->args.push_back(std::move(pat));
            c->type = r.result;
            c->loc = e.loc;
            pat = std::move(c);
        }
        const char* name = l.t == ast::like_expr::type::like    ? (l.negated ? "!~~" : "~~")
                           : l.t == ast::like_expr::type::ilike ? (l.negated ? "!~~*" : "~~*")
                                                                : (l.negated ? "!~" : "~");
        return op(name, std::move(a), std::move(pat), e.loc, out);
    }
    case K::any_all:
    {
        const auto& q = static_cast<const ast::any_all_expr&>(e);
        auto x = make<bound::quantified>(bound::kind::any_all);
        x->loc = e.loc;
        x->all = q.all;
        if (!expr(*q.left, sc, p, x->left) || !expr(*q.right, sc, p, x->array))
            return false;
        type_oid elem = types::unknown;
        if (is_unknown(*x->array))
        {
            // An unknown literal or parameter on the right is an array of the left's type ('{1,2}', $1), of text
            // where the left is unknown too.
            if (is_unknown(*x->left))
            {
                x->left->type = {types::text, -1};
                note_param(*x->left);
            }
            const type_info* lt = type_of(x->left->type.oid);
            if (!lt || !lt->array)
                return fail("42809", "op ANY/ALL (array) requires array on right side", e.loc);
            x->array->type = {lt->array, -1};
            note_param(*x->array);
        }
        const type_info* at = type_of(x->array->type.oid);
        if (!at || !at->element)
            return fail("42809", "op ANY/ALL (array) requires array on right side", e.loc);
        elem = at->element;
        resolved r;
        db_error err;
        if (!resolve_operator(q.op, is_unknown(*x->left) ? elem : x->left->type.oid, elem, r, err))
            return fail("42883", err.message, e.loc);
        if (is_unknown(*x->left))
        {
            // The type resolution chose, a polymorphic one (anyenum's =) made the array's element.
            type_oid want = !r.args.empty() ? r.args[0] : r.func->args.empty() ? elem : r.func->args[0];
            if (want == types::any || want == types::anyelement || want == types::anyenum || want == types::anyarray ||
                want == types::anynonarray || want == types::unknown)
                want = elem;
            x->left->type = {want, -1};
            note_param(*x->left);
        }
        if (r.result.oid != types::bool_)
            return fail("42809", "op ANY/ALL (array) requires operator to yield boolean", e.loc);
        x->cmp = r.func;
        x->op = q.op;
        x->type = {types::bool_, -1};
        out = std::move(x);
        return true;
    }
    case K::array:
    {
        const auto& l = static_cast<const ast::list_expr&>(e);
        auto a = make<bound::list>(bound::kind::array);
        a->loc = e.loc;
        for (const auto& x : l.items)
        {
            bound::expr_ptr b;
            if (!expr(*x, sc, p, b))
                return false;
            a->args.push_back(std::move(b));
        }
        std::vector<bound::expr*> es;
        std::vector<bound::expr_ptr*> slots;
        for (auto& x : a->args)
        {
            es.push_back(x.get());
            slots.push_back(&x);
        }
        type_ref elem;
        if (a->args.empty())
            return fail("42P18", "cannot determine type of empty array", e.loc,
                        "Explicitly cast to the desired type, for example ARRAY[]::integer[].");
        if (!unify(es, slots, elem, "ARRAY", e.loc))
            return false;
        // ARRAY[ARRAY[..], ..] is a deeper array of the same type.
        const type_info* et = type_of(elem.oid);
        if (et && et->element)
            a->type = elem;
        else if (!et || !et->array)
            return fail("42704", "could not find array type for data type " + (et ? std::string(et->name) : "?"), e.loc);
        else
            a->type = {et->array, -1};
        out = std::move(a);
        return true;
    }
    case K::row:
    {
        const auto& l = static_cast<const ast::list_expr&>(e);
        auto r = make<bound::list>(bound::kind::row);
        r->loc = e.loc;
        for (const auto& x : l.items)
        {
            bound::expr_ptr b;
            if (!expr(*x, sc, p, b))
                return false;
            // t.* in ROW() is t's columns, one field each, as Postgres expands it.
            if (x->kind == K::column && !static_cast<const ast::column_ref&>(*x).fields.empty() &&
                static_cast<const ast::column_ref&>(*x).fields.back() == "*" && b->k == bound::kind::row)
            {
                for (auto& c : static_cast<bound::list&>(*b).args)
                {
                    r->args.push_back(std::move(c));
                    r->names.push_back("f" + std::to_string(r->args.size()));
                }
                continue;
            }
            if (is_unknown(*b))
            {
                b->type = {types::text, -1};
                if (b->k == bound::kind::constant)
                    static_cast<bound::constant&>(*b).from_unknown = true;
            }
            r->args.push_back(std::move(b));
            r->names.push_back("f" + std::to_string(r->args.size()));
        }
        r->type = {types::record, -1};
        out = std::move(r);
        return true;
    }
    case K::subscript:
    {
        // The subscripts after one base, innermost first: an array takes them all at once, as Postgres' indirection.
        std::vector<const ast::subscript_expr*> chain;
        const ast::expr* inner = &e;
        while (inner->kind == K::subscript)
        {
            chain.push_back(static_cast<const ast::subscript_expr*>(inner));
            inner = chain.back()->arg.get();
        }
        std::reverse(chain.begin(), chain.end());
        bound::expr_ptr base;
        if (!expr(*inner, sc, p, base))
            return false;
        for (size_t k = 0; k < chain.size(); ++k)
        {
            const ast::subscript_expr& s = *chain[k];
            if (base->type.oid == types::jsonb)
            {
                // jsonb[k] reads as jsonb_extract_path(jsonb, k): a key of an object, an element of an array.
                if (s.slice)
                    // Postgres points at the upper bound, else the lower, else nowhere.
                    return fail("42804", "jsonb subscript does not support slices",
                                s.upper ? s.upper->loc : s.lower ? s.lower->loc : 0);
                bound::expr_ptr key;
                bool is_int = false;
                if (!jsonb_key(*s.lower, sc, p, key, is_int))
                    return false;
                std::vector<bound::expr_ptr> args;
                args.push_back(std::move(base));
                args.push_back(std::move(key));
                if (!call_of("jsonb_extract_path", std::move(args), e.loc, base))
                    return false;
                continue;
            }
            auto x = make<bound::subscript>();
            x->loc = e.loc;
            const type_info* at = type_of(base->type.oid);
            // name is a fixed array of "char" from 0 on, as pg_dump's typname[0] = '_' reads it.
            if (base->type.oid == types::name && !s.slice && s.lower)
            {
                bound::expr_ptr lo;
                if (!expr(*s.lower, sc, p, lo) || !coerce(lo, {types::int4, -1}, cast_context::assignment, e.loc))
                    return false;
                x->base = std::move(base);
                x->ranges.emplace_back(std::move(lo), nullptr);
                x->slices.push_back(false);
                x->type = {types::char_, -1};
                base = std::move(x);
                continue;
            }
            // point[k] is its coordinate k, box[k] its corner k, from 0, as Postgres' fixed arrays.
            if (is_geometric(base->type.oid) && !s.slice && s.lower)
            {
                bound::expr_ptr lo;
                if (!expr(*s.lower, sc, p, lo) || !coerce(lo, {types::int4, -1}, cast_context::assignment, e.loc))
                    return false;
                x->type = {base->type.oid == types::point ? types::float8 : types::point, -1};
                x->base = std::move(base);
                x->ranges.emplace_back(std::move(lo), nullptr);
                x->slices.push_back(false);
                base = std::move(x);
                continue;
            }
            if (!at || !at->element)
                return fail("42804", "cannot subscript type " + (at ? std::string(at->name) : "?") +
                                         " because it does not support subscripting", start_of(*s.arg));
            if (chain.size() - k > 6)
                return fail("54000", "number of array dimensions (" + std::to_string(chain.size() - k) +
                                         ") exceeds the maximum allowed (6)", e.loc);
            bool any_slice = false;
            for (size_t j = k; j < chain.size(); ++j)
            {
                const ast::subscript_expr& d = *chain[j];
                bound::expr_ptr lo, hi;
                if (d.lower && (!expr(*d.lower, sc, p, lo) || !coerce(lo, {types::int4, -1}, cast_context::assignment, e.loc)))
                    return false;
                if (d.upper && (!expr(*d.upper, sc, p, hi) || !coerce(hi, {types::int4, -1}, cast_context::assignment, e.loc)))
                    return false;
                x->ranges.emplace_back(std::move(lo), std::move(hi));
                x->slices.push_back(d.slice);
                any_slice = any_slice || d.slice;
            }
            // Beside a slice a single index n is the slice 1:n, as Postgres' transformArraySubscripts writes it.
            for (size_t j = 0; any_slice && j < x->ranges.size(); ++j)
                if (!x->slices[j])
                {
                    x->ranges[j].second = std::move(x->ranges[j].first);
                    x->ranges[j].first = typed_constant("1", {types::int4, -1}, e.loc);
                    x->slices[j] = true;
                }
            x->type = any_slice ? base->type : type_ref{at->element, -1};
            x->base = std::move(base);
            base = std::move(x);
            break;
        }
        out = std::move(base);
        return true;
    }
    case K::collate:
    {
        const auto& c = static_cast<const ast::collate_expr&>(e);
        const std::string n = c.collation.last();
        if (!m_cx.mysql)
        {
            oid id = 0;
            if (!collation_named(m_cx, c.collation, id))
                return fail("42704", "collation \"" + n + "\" for encoding \"UTF8\" does not exist", e.loc);
            if (!expr(*c.arg, sc, p, out))
                return false;
            if (is_unknown(*out) && !coerce(out, {types::text, -1}, cast_context::implicit, e.loc))
                return false;
            if (!collatable(out->type.oid))
                return fail("42804", "collations are not supported by type " + format_type(out->type.oid, -1), e.loc);
            out->type.coll = id ? id : collations::default_;
            out->explicit_coll = true;
            out->coll_loc = e.loc;
            return true;
        }
        if (n != "C" && n != "default" && n != "POSIX" && n != "c" && n != "posix")
            return fail("42704", "collation \"" + n + "\" for encoding \"UTF8\" does not exist", e.loc);
        if (!expr(*c.arg, sc, p, out))
            return false;
        const type_info* t = type_of(out->type.oid);
        if (!m_cx.mysql || (!is_unknown(*out) && (!t || t->cat != category::string)))
            return true;
        // The translator's COLLATE "default" names the connection's collation, as MySQL's CAST(x AS CHAR) takes it.
        const bool connection = n == "default";
        if (connection && m_cx.ci_literals)
            return ci_text(out->type.oid) ||
                   coerce(out, {types::text_ai_ci, -1}, cast_context::assignment, e.loc);
        if (!coerce(out, {types::text, -1}, cast_context::assignment, e.loc))
            return false;
        auto b = std::make_unique<bound::cast>();
        b->type = {types::text, -1};
        b->loc = out->loc;
        b->explicit_ = b->bytewise = true;
        b->arg = std::move(out);
        out = std::move(b);
        return true;
    }
    case K::at_time_zone:
    {
        const auto& z = static_cast<const ast::zone_expr&>(e);
        bound::expr_ptr v, zone;
        if (!expr(*z.arg, sc, p, v))
            return false;
        if (z.zone)
        {
            if (!expr(*z.zone, sc, p, zone))
                return false;
        }
        else
        {
            // AT LOCAL: timezone(current_setting('TimeZone'), x), as Postgres expands it.
            resolved s;
            db_error serr;
            const type_oid text_arg[1] = {types::text};
            if (!resolve_function("current_setting", text_arg, s, serr))
                return fail("42883", serr.message, e.loc);
            auto cs = make<bound::call>();
            cs->func = s.func;
            cs->args.push_back(typed_constant("TimeZone", {types::text, -1}, e.loc));
            cs->type = s.result;
            cs->loc = e.loc;
            zone = std::move(cs);
        }
        std::vector<type_oid> ts{is_unknown(*zone) ? types::text : zone->type.oid, v->type.oid};
        resolved r;
        db_error err;
        if (!resolve_function("timezone", ts, r, err))
            return fail("42883", err.message, e.loc);
        auto c = make<bound::call>();
        c->func = r.func;
        if (is_unknown(*zone))
            zone->type = {types::text, -1};
        // An unknown literal becomes the type the chosen timezone() takes ('19970210 173201' as timestamptz).
        if (r.args.size() == 2 && is_unknown(*v) && !coerce(v, {r.args[1], -1}, cast_context::implicit, z.arg->loc))
            return false;
        c->args.push_back(std::move(zone));
        c->args.push_back(std::move(v));
        c->type = r.result;
        c->loc = e.loc;
        out = std::move(c);
        return true;
    }
    case K::default_:
        if (p != place::values && p != place::set)
            return fail("42601", "DEFAULT is not allowed in this context", e.loc);
        out = make<bound::default_>();
        out->loc = e.loc;
        out->type = {types::unknown, -1};
        return true;
    case K::field:
    {
        const auto& f = static_cast<const ast::field_expr&>(e);
        if (f.field == "*")
            return fail("0A000", "row expansion via \"*\" is not supported here", e.loc);
        bound::expr_ptr b;
        if (!expr(*f.arg, sc, p, b))
            return false;
        return select_field(std::move(b), f.field, sc, start_of(*f.arg), out);
    }
    case K::star:
        return fail("42601", "\"*\" is not allowed here", e.loc);
    }
    return fail("XX000", "an expression the binder does not know", e.loc);
}

namespace
{

// FigureColnameInternal: a name with its strength, 2 for a column's or a function's, 1 for a cast's type or "case",
// so an outer cast or CASE names only what nothing stronger named.
int figure_name(const ast::expr& e, std::string& name)
{
    using K = ast::expr_kind;
    switch (e.kind)
    {
    case K::column:
    {
        const auto& c = static_cast<const ast::column_ref&>(e);
        if (c.fields.empty() || c.fields.back() == "*")
            return 0;
        name = c.fields.back();
        return 2;
    }
    case K::func:
        // IS JSON is a predicate in Postgres' tree, which names no column.
        if (static_cast<const ast::func_call&>(e).name.last() == "socketley_is_json")
            return 0;
        name = static_cast<const ast::func_call&>(e).name.last();
        // JSON_ARRAY(query) is a COALESCE over the aggregate of a subquery the parser names json_array_query.
        if (const auto& f = static_cast<const ast::func_call&>(e); name == "coalesce" && !f.args.empty() &&
                                                                    f.args[0]->kind == K::sublink)
            if (const auto& sl = static_cast<const ast::sublink_expr&>(*f.args[0]);
                sl.sub && sl.sub->from.size() == 1 && sl.sub->from[0]->alias.name == "json_array_query")
                name = "json_array";
        return 2;
    case K::cast:
    {
        const auto& c = static_cast<const ast::cast_expr&>(e);
        const int strength = figure_name(*c.arg, name);
        if (strength > 1)
            return strength;
        const type_info* t = type_by_name(c.type.name.last());
        name = t ? std::string(t->name) : c.type.name.last();
        return 1;
    }
    case K::case_:
    {
        const auto& c = static_cast<const ast::case_expr&>(e);
        const int strength = c.otherwise ? figure_name(*c.otherwise, name) : 0;
        if (strength > 1)
            return strength;
        name = "case";
        return 1;
    }
    case K::sublink:
    {
        const auto& s = static_cast<const ast::sublink_expr&>(e);
        if (s.t == ast::sublink_expr::type::exists)
            return name = "exists", 2;
        if (s.t == ast::sublink_expr::type::array)
            return name = "array", 2;
        if (s.t == ast::sublink_expr::type::scalar && s.sub && !s.sub->targets.empty())
        {
            const auto& t = s.sub->targets.front();
            if (!t.alias.empty())
                return name = t.alias, 2;
            // The subquery's target always has a name, ?column? among them, and it is strong.
            std::string inner;
            name = figure_name(*t.value, inner) > 0 ? inner : "?column?";
            return 2;
        }
        return 0;
    }
    case K::at_time_zone: name = "timezone"; return 2;   // the grammar's timezone() call
    case K::array: name = "array"; return 2;
    case K::row: name = "row"; return 2;
    case K::collate: return figure_name(*static_cast<const ast::collate_expr&>(e).arg, name);
    case K::subscript: return figure_name(*static_cast<const ast::subscript_expr&>(e).arg, name);
    case K::field:
        if (const auto& f = static_cast<const ast::field_expr&>(e); f.field != "*")
            return name = f.field, 2;
        return 0;
    default: return 0;
    }
}

}   // namespace

std::string binder::column_name(const ast::expr& e)
{
    std::string name;
    return figure_name(e, name) > 0 ? name : "?column?";
}

bool same(const bound::expr& a, const bound::expr& b)
{
    if (a.k != b.k || a.type.oid != b.type.oid)
        return false;
    switch (a.k)
    {
    case bound::kind::column:
    {
        const auto& x = static_cast<const bound::column&>(a);
        const auto& y = static_cast<const bound::column&>(b);
        return x.rte == y.rte && x.attno == y.attno && x.levels_up == y.levels_up;
    }
    case bound::kind::constant:
    {
        const auto& x = static_cast<const bound::constant&>(a);
        const auto& y = static_cast<const bound::constant&>(b);
        return x.null == y.null && x.text == y.text;
    }
    case bound::kind::param:
        return static_cast<const bound::param&>(a).number == static_cast<const bound::param&>(b).number;
    case bound::kind::call:
    {
        const auto& x = static_cast<const bound::call&>(a);
        const auto& y = static_cast<const bound::call&>(b);
        if (x.func != y.func || x.args.size() != y.args.size() || x.out_column != y.out_column)
            return false;
        for (size_t i = 0; i < x.args.size(); ++i)
            if (!same(*x.args[i], *y.args[i]))
                return false;
        return true;
    }
    case bound::kind::cast:
    {
        const auto& x = static_cast<const bound::cast&>(a);
        const auto& y = static_cast<const bound::cast&>(b);
        return x.type.typmod == y.type.typmod && (x.domain ? x.domain->domain : 0) == (y.domain ? y.domain->domain : 0) &&
               x.domain_elements == y.domain_elements && same(*x.arg, *y.arg);
    }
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
    {
        const auto& x = static_cast<const bound::list&>(a);
        const auto& y = static_cast<const bound::list&>(b);
        if (x.args.size() != y.args.size() || x.levels_up != y.levels_up || x.outer_id != y.outer_id)
            return false;
        for (size_t i = 0; i < x.args.size(); ++i)
            if (!same(*x.args[i], *y.args[i]))
                return false;
        return true;
    }
    case bound::kind::case_:
    {
        const auto& x = static_cast<const bound::case_&>(a);
        const auto& y = static_cast<const bound::case_&>(b);
        if (x.whens.size() != y.whens.size() || !x.otherwise != !y.otherwise ||
            (x.otherwise && !same(*x.otherwise, *y.otherwise)))
            return false;
        for (size_t i = 0; i < x.whens.size(); ++i)
            if (!same(*x.whens[i].first, *y.whens[i].first) || !same(*x.whens[i].second, *y.whens[i].second))
                return false;
        return true;
    }
    case bound::kind::null_test:
    case bound::kind::bool_test:
    case bound::kind::distinct:
    {
        const auto& x = static_cast<const bound::test&>(a);
        const auto& y = static_cast<const bound::test&>(b);
        return x.negated == y.negated && x.w == y.w && x.cmp == y.cmp && same(*x.arg, *y.arg) && !x.other == !y.other &&
               (!x.other || same(*x.other, *y.other));
    }
    case bound::kind::in_list:
    case bound::kind::any_all:
    {
        const auto& x = static_cast<const bound::quantified&>(a);
        const auto& y = static_cast<const bound::quantified&>(b);
        if (x.cmp != y.cmp || x.all != y.all || x.items.size() != y.items.size() || !same(*x.left, *y.left) ||
            !x.array != !y.array || (x.array && !same(*x.array, *y.array)))
            return false;
        for (size_t i = 0; i < x.items.size(); ++i)
            if (!same(*x.items[i], *y.items[i]))
                return false;
        return true;
    }
    case bound::kind::field:
    {
        const auto& x = static_cast<const bound::field&>(a);
        const auto& y = static_cast<const bound::field&>(b);
        return x.attno == y.attno && same(*x.base, *y.base);
    }
    case bound::kind::aggregate:
    {
        const auto& x = static_cast<const bound::aggregate&>(a);
        const auto& y = static_cast<const bound::aggregate&>(b);
        if (x.func != y.func || x.star != y.star || x.distinct != y.distinct || x.args.size() != y.args.size() ||
            x.order.size() != y.order.size() || !x.filter != !y.filter || (x.filter && !same(*x.filter, *y.filter)) ||
            x.levels_up != y.levels_up || x.outer_id != y.outer_id)
            return false;
        for (size_t i = 0; i < x.args.size(); ++i)
            if (!same(*x.args[i], *y.args[i]))
                return false;
        for (size_t i = 0; i < x.order.size(); ++i)
            if (x.order[i].second != y.order[i].second || !same(*x.order[i].first, *y.order[i].first))
                return false;
        return true;
    }
    default:
        // The rest (sublinks, windows ...) match only as the same node.
        return &a == &b;
    }
}

}   // namespace detail

bool domain_rule_of(const domain_desc& d, const bind_context& cx, std::shared_ptr<const bound::domain_rule>& out,
                    bind_error& err)
{
    out.reset();
    std::shared_ptr<const bound::domain_rule> elements;
    if (d.base_domain)
        if (const domain_desc* e = cx.catalog ? cx.catalog->domain(d.base_domain) : nullptr; e && e->id != d.id)
            if (!domain_rule_of(*e, cx, elements, err))
                return false;
    if (!d.not_null && d.checks.empty() && !elements)
        return true;
    auto rule = std::make_shared<bound::domain_rule>();
    rule->elements = std::move(elements);
    rule->domain = d.id;
    rule->name = d.name;
    rule->base = d.base;
    rule->not_null = d.not_null;
    for (const domain_desc::check& k : d.checks)
    {
        bound::expr_ptr x;
        if (!bind_expression(k.sql, domain_value_relation(d), cx, type_ref{types::bool_, -1}, x, err))
        {
            err.message = "in domain \"" + d.name + "\": " + err.message;
            return false;
        }
        rule->checks.emplace_back(k.name, std::move(x));
    }
    out = std::move(rule);
    return true;
}

}   // namespace socketley::sql::db
