// The tree of sql_parse written back as SQL: every compound expression in parentheses, every name a keyword could
// take quoted, so that what it writes parses back to the same tree.
#include <algorithm>
#include <cstdlib>
#include <string>
#include <vector>

#include "sql_keywords.h"
#include "sql_parse.h"

namespace socketley::sql::ast
{

namespace
{

std::string ident(std::string_view s)
{
    bool plain = !s.empty() && ((s[0] >= 'a' && s[0] <= 'z') || s[0] == '_');
    for (const char c : s)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '$'))
            plain = false;
    if (plain && keyword_class(s) == kw_class::none)
        return std::string(s);
    std::string out = "\"";
    for (const char c : s)
    {
        out += c;
        if (c == '"')
            out += '"';
    }
    return out + "\"";
}

std::string literal(std::string_view s)
{
    std::string out = "'";
    for (const char c : s)
    {
        out += c;
        if (c == '\'')
            out += '\'';
    }
    return out + "'";
}

// A name where any keyword may stand: after a dot, after AS, an option's name.
std::string label(std::string_view s)
{
    bool plain = !s.empty() && ((s[0] >= 'a' && s[0] <= 'z') || s[0] == '_');
    for (const char c : s)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '$'))
            plain = false;
    return plain ? std::string(s) : ident(s);
}

std::string dotted(const std::vector<std::string>& parts)
{
    std::string out;
    for (const auto& p : parts)
    {
        if (!out.empty())
            out += '.';
        out += p == "*" ? std::string("*") : out.empty() ? ident(p) : label(p);
    }
    return out;
}

std::string name(const qname& q) { return dotted(q.parts); }

// An operator's name as DDL writes it: the symbol, or OPERATOR(schema.symbol).
std::string op_name(const qname& q)
{
    if (q.parts.size() < 2)
        return q.parts.empty() ? std::string() : q.parts.back();
    return "OPERATOR(" + dotted({q.parts.begin(), q.parts.end() - 1}) + "." + q.parts.back() + ")";
}

std::string role(const role_spec& r)
{
    switch (r.t)
    {
    case role_spec::type::public_: return "PUBLIC";
    case role_spec::type::current_user: return "CURRENT_USER";
    case role_spec::type::current_role: return "CURRENT_ROLE";
    case role_spec::type::session_user: return "SESSION_USER";
    case role_spec::type::name: break;
    }
    return ident(r.name);
}

std::string roles(const std::vector<role_spec>& v)
{
    std::string q;
    for (size_t i = 0; i < v.size(); ++i)
        q += (i ? ", " : "") + role(v[i]);
    return q;
}

std::string upper(std::string s)
{
    for (char& c : s)
        c = static_cast<char>(c >= 'a' && c <= 'z' ? c - 32 : c);
    return s;
}

// A name dotted in one string, as settings and options keep it, in at most `most` parts.
std::string dotted_text(std::string_view s, size_t most = SIZE_MAX)
{
    std::vector<std::string_view> parts;
    for (size_t from = 0;;)
    {
        const size_t dot = s.find('.', from);
        parts.push_back(s.substr(from, dot == std::string_view::npos ? std::string_view::npos : dot - from));
        if (dot == std::string_view::npos)
            break;
        from = dot + 1;
    }
    // A part that held dots was quoted: then as few parts as fit max_name each, none of them empty.
    if (parts.size() > most || std::any_of(parts.begin(), parts.end(), [](std::string_view p) { return p.empty(); }))
    {
        parts.clear();
        size_t from = 0;
        while (s.size() - from > max_name && parts.size() + 1 < most)
        {
            size_t cut = std::string_view::npos;
            for (size_t d = s.find('.', from + 1); d != std::string_view::npos && d - from <= max_name && d + 1 < s.size();
                 d = s.find('.', d + 1))
                cut = d;
            if (cut == std::string_view::npos)
                break;
            parts.push_back(s.substr(from, cut - from));
            from = cut + 1;
        }
        parts.push_back(s.substr(from));
    }
    // A part after the dot is a ColId as Postgres' var_name reads it, so a reserved word there is quoted too.
    std::string out;
    for (const auto p : parts)
        out += (out.empty() ? "" : ".") + ident(p);
    return out;
}

std::string names(const std::vector<std::string>& v)
{
    std::string out;
    for (const auto& n : v)
        out += (out.empty() ? "" : ", ") + ident(n);
    return out;
}

class writer
{
public:
    std::string out;

    // ── expressions ──────────────────────────────────────────────────────────

    std::string e(const expr& x)
    {
        switch (x.kind)
        {
        case expr_kind::column: return dotted(static_cast<const column_ref&>(x).fields);
        case expr_kind::constant: return constant_(static_cast<const constant&>(x));
        case expr_kind::param: return "$" + std::to_string(static_cast<const param_ref&>(x).number);
        case expr_kind::op:
        {
            const auto& o = static_cast<const op_expr&>(x);
            const std::string op = o.op_schema.parts.empty() ? o.op : "OPERATOR(" + name(o.op_schema) + "." + o.op + ")";
            if (!o.left)
                return "(" + op + " " + e(*o.right) + ")";
            return "(" + e(*o.left) + " " + op + " " + e(*o.right) + ")";
        }
        case expr_kind::and_:
        case expr_kind::or_:
        {
            const auto& b = static_cast<const bool_expr&>(x);
            std::string s = "(";
            for (size_t i = 0; i < b.args.size(); ++i)
                s += (i ? (x.kind == expr_kind::and_ ? " AND " : " OR ") : "") + e(*b.args[i]);
            return s + ")";
        }
        case expr_kind::not_: return "(NOT " + e(*static_cast<const bool_expr&>(x).args[0]) + ")";
        case expr_kind::func: return func(static_cast<const func_call&>(x));
        case expr_kind::cast:
        {
            const auto& c = static_cast<const cast_expr&>(x);
            return "CAST(" + e(*c.arg) + " AS " + to_sql(c.type) + ")";
        }
        case expr_kind::case_:
        {
            const auto& c = static_cast<const case_expr&>(x);
            std::string s = "CASE";
            if (c.arg)
                s += " " + e(*c.arg);
            for (const auto& [w, t] : c.whens)
                s += " WHEN " + e(*w) + " THEN " + e(*t);
            if (c.otherwise)
                s += " ELSE " + e(*c.otherwise);
            return s + " END";
        }
        case expr_kind::sublink:
        {
            const auto& s = static_cast<const sublink_expr&>(x);
            const std::string q = "(" + select(*s.sub) + ")";
            switch (s.t)
            {
            case sublink_expr::type::exists: return "EXISTS " + q;
            case sublink_expr::type::scalar: return q;
            case sublink_expr::type::array: return "ARRAY" + q;
            case sublink_expr::type::any:
                if (s.op == "=")
                    return "(" + e(*s.test) + (s.negated ? " NOT IN " : " IN ") + q + ")";
                return "(" + e(*s.test) + " " + s.op + " ANY " + q + ")";
            case sublink_expr::type::all: return "(" + e(*s.test) + " " + s.op + " ALL " + q + ")";
            }
            return q;
        }
        case expr_kind::in_list:
        {
            const auto& i = static_cast<const in_expr&>(x);
            return "(" + e(*i.arg) + (i.negated ? " NOT IN (" : " IN (") + list(i.list) + "))";
        }
        case expr_kind::between:
        {
            const auto& b = static_cast<const between_expr&>(x);
            return "(" + e(*b.arg) + (b.negated ? " NOT" : "") + " BETWEEN " + (b.symmetric ? "SYMMETRIC " : "") +
                   e(*b.low) + " AND " + e(*b.high) + ")";
        }
        case expr_kind::null_test:
        case expr_kind::bool_test:
        {
            const auto& t = static_cast<const test_expr&>(x);
            static const char* what[] = {"NULL", "TRUE", "FALSE", "UNKNOWN"};
            return "(" + e(*t.arg) + (t.negated ? " IS NOT " : " IS ") + what[static_cast<int>(t.w)] + ")";
        }
        case expr_kind::distinct:
        {
            const auto& d = static_cast<const distinct_expr&>(x);
            return "(" + e(*d.left) + (d.negated ? " IS NOT DISTINCT FROM " : " IS DISTINCT FROM ") + e(*d.right) + ")";
        }
        case expr_kind::like:
        {
            const auto& l = static_cast<const like_expr&>(x);
            static const char* ops[] = {"LIKE", "ILIKE", "SIMILAR TO"};
            std::string s = "(" + e(*l.arg) + (l.negated ? " NOT " : " ") + ops[static_cast<int>(l.t)] + " " + e(*l.pattern);
            if (l.escape)
                s += " ESCAPE " + e(*l.escape);
            return s + ")";
        }
        case expr_kind::any_all:
        {
            const auto& a = static_cast<const any_all_expr&>(x);
            return "(" + e(*a.left) + " " + a.op + (a.all ? " ALL (" : " ANY (") + e(*a.right) + "))";
        }
        case expr_kind::array: return "ARRAY" + array(static_cast<const list_expr&>(x));
        case expr_kind::row:
        {
            const auto& r = static_cast<const list_expr&>(x);
            return (r.explicit_row ? "ROW(" : "(") + list(r.items) + ")";
        }
        case expr_kind::subscript:
        {
            // A chain is one subscripting: parenthesized links would read back as a subscript of a slice.
            std::vector<const subscript_expr*> chain;
            const expr* a = &x;
            for (; a->kind == expr_kind::subscript; a = static_cast<const subscript_expr*>(a)->arg.get())
                chain.push_back(static_cast<const subscript_expr*>(a));
            const bool slice = std::any_of(chain.begin(), chain.end(), [](const subscript_expr* s) { return s->slice; });
            std::string out = "(" + e(*a) + ")";
            for (auto it = chain.rbegin(); it != chain.rend(); ++it)
                out += subscript(**it, slice);
            return out;
        }
        case expr_kind::field:
        {
            const auto& f = static_cast<const field_expr&>(x);
            return "(" + e(*f.arg) + ")." + (f.field == "*" ? std::string("*") : ident(f.field));
        }
        case expr_kind::collate:
        {
            const auto& c = static_cast<const collate_expr&>(x);
            return "(" + e(*c.arg) + " COLLATE " + name(c.collation) + ")";
        }
        case expr_kind::at_time_zone:
        {
            const auto& z = static_cast<const zone_expr&>(x);
            return "(" + e(*z.arg) + (z.zone ? " AT TIME ZONE " + e(*z.zone) : std::string(" AT LOCAL")) + ")";
        }
        case expr_kind::default_: return "DEFAULT";
        case expr_kind::star: return "*";
        }
        return "NULL";
    }

    // One link of a chain; in a chain with a slice, [n] is [1:n], as Postgres stores it.
    static std::string subscript(const subscript_expr& s, bool in_slice = false)
    {
        writer w;
        if (in_slice && !s.slice)
            return "[1:" + w.e(*s.lower) + "]";
        std::string out = "[";
        if (s.lower)
            out += w.e(*s.lower);
        if (s.slice)
        {
            out += ":";
            if (s.upper)
                out += w.e(*s.upper);
        }
        return out + "]";
    }

    std::string constant_(const constant& c)
    {
        switch (c.t)
        {
        case constant::type::integer:
        case constant::type::numeric: return c.value[0] == '-' ? "(" + c.value + ")" : c.value;
        case constant::type::string: return literal(c.value);
        case constant::type::bit_string:
            return (c.value[0] == 'b' ? "B" : "X") + literal(std::string_view(c.value).substr(1));
        case constant::type::boolean: return c.value == "t" ? "TRUE" : "FALSE";
        case constant::type::null: return "NULL";
        }
        return "NULL";
    }

    std::string list(const std::vector<expr_ptr>& v)
    {
        std::string s;
        for (size_t i = 0; i < v.size(); ++i)
            s += (i ? ", " : "") + e(*v[i]);
        return s;
    }

    std::string array(const list_expr& a)
    {
        bool nested = !a.items.empty();
        for (const auto& i : a.items)
            if (i->kind != expr_kind::array)
                nested = false;
        if (!nested)
            return "[" + list(a.items) + "]";
        std::string s = "[";
        for (size_t i = 0; i < a.items.size(); ++i)
            s += (i ? ", " : "") + array(static_cast<const list_expr&>(*a.items[i]));
        return s + "]";
    }

    std::string sort(const std::vector<sort_by>& v)
    {
        std::string s;
        for (size_t i = 0; i < v.size(); ++i)
        {
            const sort_by& b = v[i];
            s += (i ? ", " : "") + e(*b.e);
            switch (b.d)
            {
            case sort_by::dir::asc: s += " ASC"; break;
            case sort_by::dir::desc: s += " DESC"; break;
            case sort_by::dir::using_:
            {
                const size_t dot = b.using_op.rfind('.');
                s += dot == std::string::npos
                         ? " USING " + b.using_op
                         : " USING OPERATOR(" + dotted_text(b.using_op.substr(0, dot)) + "." + b.using_op.substr(dot + 1) + ")";
                break;
            }
            case sort_by::dir::none: break;
            }
            if (b.n != sort_by::nulls::none)
                s += b.n == sort_by::nulls::first ? " NULLS FIRST" : " NULLS LAST";
        }
        return s;
    }

    static bool value_function(const func_call& f, bool& precision)
    {
        if (f.name.parts.size() != 1 || f.agg_star || f.agg_distinct || f.variadic || !f.agg_order.empty() ||
            f.filter || f.over || !f.arg_names.empty())
            return false;
        const std::string& n = f.name.parts[0];
        precision = n == "current_time" || n == "current_timestamp" || n == "localtime" || n == "localtimestamp";
        const bool plain = n == "current_date" || n == "current_role" || n == "current_user" || n == "session_user" ||
                           n == "system_user" || n == "user" || n == "current_catalog" || n == "current_schema";
        if (precision)
            return f.args.empty() ||
                   (f.args.size() == 1 && f.args[0]->kind == expr_kind::constant &&
                    static_cast<const constant&>(*f.args[0]).t == constant::type::integer &&
                    static_cast<const constant&>(*f.args[0]).value[0] != '-');
        return plain && f.args.empty();
    }

    std::string func(const func_call& f)
    {
        // The parser's form of IS JSON, written back as the predicate.
        if (f.name.parts.size() == 2 && f.name.parts[1] == "socketley_is_json" && f.args.size() == 2 &&
            f.args[1]->kind == expr_kind::constant)
        {
            const int what = std::atoi(static_cast<const constant&>(*f.args[1]).value.c_str());
            static constexpr const char* item[] = {"", " SCALAR", " ARRAY", " OBJECT"};
            return "(" + e(*f.args[0]) + " IS JSON" + item[what & 3] + (what & 4 ? " WITH UNIQUE KEYS" : "") + ")";
        }
        bool precision = false;
        if (value_function(f, precision))
        {
            std::string s = f.name.parts[0];
            if (!f.args.empty())
                s += "(" + static_cast<const constant&>(*f.args[0]).value + ")";
            return s;
        }
        // Functions whose keyword grammar takes a plain argument list are written with their keyword.
        const bool bare = f.name.parts.size() == 1 && !f.agg_star && !f.agg_distinct && !f.variadic &&
                          f.agg_order.empty() && f.arg_names.empty() && !f.filter && !f.over && !f.within_group &&
                          ((f.name.parts[0] == "nullif" && f.args.size() == 2) ||
                           ((f.name.parts[0] == "coalesce" || f.name.parts[0] == "greatest" ||
                             f.name.parts[0] == "least" || f.name.parts[0] == "grouping") && !f.args.empty()) ||
                           f.name.parts[0] == "substring" || f.name.parts[0] == "overlay");
        std::string s = (bare ? f.name.parts[0] : name(f.name)) + "(";
        if (f.agg_star)
            s += "*";
        else
        {
            if (f.agg_distinct)
                s += "DISTINCT ";
            for (size_t i = 0; i < f.args.size(); ++i)
            {
                if (i)
                    s += ", ";
                if (f.variadic && i + 1 == f.args.size())
                    s += "VARIADIC ";
                if (i < f.arg_names.size() && !f.arg_names[i].empty())
                    s += ident(f.arg_names[i]) + " => ";
                s += e(*f.args[i]);
            }
            if (!f.agg_order.empty() && !f.within_group)
                s += " ORDER BY " + sort(f.agg_order);
        }
        s += ")";
        if (f.within_group)
            s += " WITHIN GROUP (ORDER BY " + sort(f.agg_order) + ")";
        if (f.filter)
            s += " FILTER (WHERE " + e(*f.filter) + ")";
        // RESPECT NULLS is the default and Postgres' deparse leaves it out.
        if (f.null_treatment == func_call::nulls::ignore)
            s += " IGNORE NULLS";
        if (f.over)
            s += " OVER " + (f.over->ref.empty() || !window_empty(*f.over) ? window(*f.over) : ident(f.over->ref));
        return s;
    }

    static bool window_empty(const window_def& w)
    {
        return w.partition.empty() && w.order.empty() && w.mode == window_def::frame::none;
    }

    std::string bound(const frame_bound& b)
    {
        switch (b.t)
        {
        case frame_bound::type::unbounded_preceding: return "UNBOUNDED PRECEDING";
        case frame_bound::type::unbounded_following: return "UNBOUNDED FOLLOWING";
        case frame_bound::type::current_row: return "CURRENT ROW";
        case frame_bound::type::preceding: return e(*b.offset) + " PRECEDING";
        case frame_bound::type::following: return e(*b.offset) + " FOLLOWING";
        }
        return "CURRENT ROW";
    }

    std::string window(const window_def& w)
    {
        std::string s = "(";
        const auto sep = [&] {
            if (s.size() > 1)
                s += " ";
        };
        if (!w.ref.empty())
            s += ident(w.ref);
        if (!w.partition.empty())
            sep(), s += "PARTITION BY " + list(w.partition);
        if (!w.order.empty())
            sep(), s += "ORDER BY " + sort(w.order);
        if (w.mode != window_def::frame::none)
        {
            sep();
            s += w.mode == window_def::frame::rows ? "ROWS " : w.mode == window_def::frame::range ? "RANGE " : "GROUPS ";
            s += w.has_end ? "BETWEEN " + bound(w.start) + " AND " + bound(w.end) : bound(w.start);
            static const char* ex[] = {"", " EXCLUDE CURRENT ROW", " EXCLUDE GROUP", " EXCLUDE TIES", " EXCLUDE NO OTHERS"};
            s += ex[static_cast<int>(w.excl)];
        }
        return s + ")";
    }

    // ── SELECT ───────────────────────────────────────────────────────────────

    std::string with(const with_clause& w)
    {
        std::string s = w.recursive ? "WITH RECURSIVE " : "WITH ";
        for (size_t i = 0; i < w.ctes.size(); ++i)
        {
            const cte& c = w.ctes[i];
            s += (i ? ", " : "") + ident(c.name);
            if (!c.columns.empty())
                s += "(" + names(c.columns) + ")";
            s += " AS ";
            if (c.materialized == cte::mat::yes)
                s += "MATERIALIZED ";
            else if (c.materialized == cte::mat::no)
                s += "NOT MATERIALIZED ";
            s += "(" + stmt(*c.query) + ")";
            if (c.search)
                s += std::string(" SEARCH ") + (c.search->breadth ? "BREADTH" : "DEPTH") + " FIRST BY " +
                     names(c.search->by) + " SET " + ident(c.search->set);
            if (c.cycle)
            {
                s += " CYCLE " + names(c.cycle->cols) + " SET " + ident(c.cycle->mark);
                if (c.cycle->to)
                    s += " TO " + e(*c.cycle->to) + " DEFAULT " + e(*c.cycle->dflt);
                s += " USING " + ident(c.cycle->path);
            }
        }
        return s + " ";
    }

    std::string targets(const std::vector<target>& v)
    {
        std::string s;
        for (size_t i = 0; i < v.size(); ++i)
        {
            s += (i ? ", " : "") + e(*v[i].value);
            if (!v[i].alias.empty())
                s += " AS " + label(v[i].alias);
        }
        return s;
    }

    std::string group(const grouping& g)
    {
        switch (g.t)
        {
        case grouping::type::expr: return e(*g.e);
        case grouping::type::empty: return "()";
        case grouping::type::rollup:
        case grouping::type::cube:
        case grouping::type::sets:
        {
            std::string s = g.t == grouping::type::rollup ? "ROLLUP (" : g.t == grouping::type::cube ? "CUBE (" : "GROUPING SETS (";
            for (size_t i = 0; i < g.items.size(); ++i)
                s += (i ? ", " : "") + group(g.items[i]);
            return s + ")";
        }
        }
        return "()";
    }

    std::string alias(const alias_clause& a, const function_ref* fn = nullptr)
    {
        std::string s;
        const bool defs = fn && !fn->column_types.empty();
        if (!a.present() && !defs)
            return s;
        s = " AS";
        if (a.present())
            s += " " + ident(a.name);
        if (defs)
        {
            s += " (";
            for (size_t i = 0; i < fn->column_types.size(); ++i)
                s += (i ? ", " : "") + ident(fn->column_types[i].first) + " " + to_sql(fn->column_types[i].second);
            s += ")";
        }
        else if (!a.columns.empty())
            s += " (" + names(a.columns) + ")";
        return s;
    }

    std::string from(const from_item& f)
    {
        switch (f.kind)
        {
        case from_kind::table:
        {
            const auto& t = static_cast<const table_ref&>(f);
            std::string s = (t.only ? "ONLY " : "") + name(t.name) + alias(t.alias);
            if (!t.sample_method.parts.empty())
            {
                s += " TABLESAMPLE " + name(t.sample_method) + "(" + list(t.sample_args) + ")";
                if (t.sample_seed)
                    s += " REPEATABLE (" + e(*t.sample_seed) + ")";
            }
            return s;
        }
        case from_kind::subselect:
        {
            const auto& s = static_cast<const subselect_ref&>(f);
            return (s.lateral ? "LATERAL (" : "(") + select(*s.sub) + ")" + alias(s.alias);
        }
        case from_kind::function:
        {
            const auto& fn = static_cast<const function_ref&>(f);
            std::string s = fn.lateral ? "LATERAL " : "";
            if (fn.rows_from)
            {
                s += "ROWS FROM (";
                for (size_t i = 0; i < fn.funcs.size(); ++i)
                {
                    s += (i ? ", " : "") + e(*fn.funcs[i]);
                    if (i < fn.func_column_types.size() && !fn.func_column_types[i].empty())
                    {
                        s += " AS (";
                        for (size_t k = 0; k < fn.func_column_types[i].size(); ++k)
                            s += (k ? ", " : "") + ident(fn.func_column_types[i][k].first) + " " +
                                 to_sql(fn.func_column_types[i][k].second);
                        s += ")";
                    }
                }
                s += ")";
            }
            else
                s += e(*fn.funcs[0]);
            if (fn.ordinality)
                s += " WITH ORDINALITY";
            return s + alias(fn.alias, &fn);
        }
        case from_kind::join:
        {
            const auto& j = static_cast<const join_ref&>(f);
            std::string s = "(" + from(*j.left);
            if (j.t == join_ref::type::cross)
                s += " CROSS JOIN ";
            else
            {
                s += j.natural ? " NATURAL" : "";
                static const char* types[] = {" JOIN ", " LEFT JOIN ", " RIGHT JOIN ", " FULL JOIN ", " CROSS JOIN "};
                s += types[static_cast<int>(j.t)];
            }
            s += from(*j.right);
            if (j.on)
                s += " ON " + e(*j.on);
            else if (!j.using_cols.empty())
            {
                s += " USING (" + names(j.using_cols) + ")";
                if (!j.using_alias.empty())
                    s += " AS " + ident(j.using_alias);
            }
            return s + ")" + alias(j.alias);
        }
        }
        return std::string();
    }

    std::string from_list(const std::vector<from_ptr>& v)
    {
        std::string s;
        for (size_t i = 0; i < v.size(); ++i)
            s += (i ? ", " : "") + from(*v[i]);
        return s;
    }

    std::string select(const select_stmt& q)
    {
        std::string s = q.with ? with(*q.with) : std::string();
        switch (q.t)
        {
        case select_stmt::type::simple:
            s += "SELECT";
            if (q.dist == select_stmt::distinct::all)
                s += " ALL";
            else if (q.dist == select_stmt::distinct::distinct)
                s += " DISTINCT";
            else if (q.dist == select_stmt::distinct::on)
                s += " DISTINCT ON (" + list(q.distinct_on) + ")";
            if (!q.targets.empty())
                s += " " + targets(q.targets);
            if (q.into)
                s += std::string(" INTO ") + (q.into_temp ? "TEMPORARY " : q.into_unlogged ? "UNLOGGED " : "") + "TABLE " + name(*q.into);
            if (!q.from.empty())
                s += " FROM " + from_list(q.from);
            if (q.where)
                s += " WHERE " + e(*q.where);
            if (!q.group_by.empty())
            {
                s += q.group_distinct ? " GROUP BY DISTINCT " : " GROUP BY ";
                for (size_t i = 0; i < q.group_by.size(); ++i)
                    s += (i ? ", " : "") + group(q.group_by[i]);
            }
            if (q.having)
                s += " HAVING " + e(*q.having);
            for (size_t i = 0; i < q.windows.size(); ++i)
                s += (i ? ", " : " WINDOW ") + ident(q.windows[i].name) + " AS " + window(q.windows[i]);
            break;
        case select_stmt::type::values:
            s += "VALUES ";
            for (size_t i = 0; i < q.values.size(); ++i)
                s += (i ? ", (" : "(") + list(q.values[i]) + ")";
            break;
        case select_stmt::type::set_op:
        {
            static const char* ops[] = {" UNION ", " INTERSECT ", " EXCEPT "};
            s += "(" + select(*q.left) + ")" + ops[static_cast<int>(q.op)] + (q.set_all ? "ALL " : "") + "(" +
                 select(*q.right) + ")";
            break;
        }
        }
        if (!q.order_by.empty())
            s += " ORDER BY " + sort(q.order_by);
        if (q.limit)
        {
            const bool all = q.limit->kind == expr_kind::constant && static_cast<const constant&>(*q.limit).t == constant::type::null;
            if (q.fetch_with_ties)
                s += " FETCH FIRST " + e(*q.limit) + " ROWS WITH TIES";
            else
                s += " LIMIT " + (all ? std::string("ALL") : e(*q.limit));
        }
        if (q.offset)
            s += " OFFSET " + e(*q.offset);
        for (const locking& l : q.locks)
        {
            static const char* st[] = {" FOR UPDATE", " FOR NO KEY UPDATE", " FOR SHARE", " FOR KEY SHARE"};
            s += st[static_cast<int>(l.s)];
            for (size_t i = 0; i < l.of.size(); ++i)
                s += (i ? ", " : " OF ") + name(l.of[i]);
            if (l.w == locking::wait::nowait)
                s += " NOWAIT";
            else if (l.w == locking::wait::skip_locked)
                s += " SKIP LOCKED";
        }
        return s;
    }

    // ── statements ───────────────────────────────────────────────────────────

    std::string option_value(const option& o)
    {
        switch (o.k)
        {
        case option::kind::none: return std::string();
        case option::kind::string: return literal(o.value);
        case option::kind::number: return o.value;
        case option::kind::word:
            return keyword_class(o.value) == kw_class::reserved && o.value != "on" ? ident(o.value) : label(o.value);
        case option::kind::star: return "*";
        case option::kind::list: return "(" + names(o.list) + ")";
        }
        return std::string();
    }

    std::string generic(const std::vector<option>& v)
    {
        std::string s = "(";
        for (size_t i = 0; i < v.size(); ++i)
        {
            s += (i ? ", " : "") + label(v[i].name);
            if (v[i].k != option::kind::none)
                s += " " + option_value(v[i]);
        }
        return s + ")";
    }

    std::string reloptions(const std::vector<option>& v)
    {
        std::string s = "(";
        for (size_t i = 0; i < v.size(); ++i)
        {
            s += (i ? ", " : "") + dotted_text(v[i].name, 2);
            if (v[i].k != option::kind::none)
                s += " = " + option_value(v[i]);
        }
        return s + ")";
    }

    std::string seq(const sequence_options& o)
    {
        std::string s;
        for (const option& x : o.items)
        {
            s += " ";
            if (x.name == "as")
                s += "AS " + x.value;
            else if (x.name == "increment")
                s += "INCREMENT BY " + x.value;
            else if (x.name == "start")
                s += "START WITH " + x.value;
            else if (x.name == "restart")
                s += x.k == option::kind::none ? std::string("RESTART") : "RESTART WITH " + x.value;
            else if (x.name == "owned by")
                s += x.k == option::kind::word ? std::string("OWNED BY NONE") : "OWNED BY " + dotted(x.list);
            else if (x.name == "sequence name")
                s += "SEQUENCE NAME " + dotted(x.list);
            else
            {
                std::string n = x.name;
                for (char& c : n)
                    c = static_cast<char>(c >= 'a' && c <= 'z' ? c - 32 : c);
                s += n;
                if (x.k != option::kind::none)
                    s += " " + x.value;
            }
        }
        return s;
    }

    std::string returning(const returning_list& r)
    {
        if (r.targets.empty())
            return std::string();
        std::string s = " RETURNING ";
        if (!r.old_alias.empty() || !r.new_alias.empty())
        {
            s += "WITH (";
            if (!r.old_alias.empty())
                s += "OLD AS " + ident(r.old_alias);
            if (!r.new_alias.empty())
                s += (r.old_alias.empty() ? "NEW AS " : ", NEW AS ") + ident(r.new_alias);
            s += ") ";
        }
        return s + targets(r.targets);
    }

    std::string indirection(const std::vector<expr_ptr>& v)
    {
        std::string s;
        for (const auto& x : v)
        {
            if (x->kind == expr_kind::constant)
                s += "." + ident(static_cast<const constant&>(*x).value);
            else
                s += subscript(static_cast<const subscript_expr&>(*x));
        }
        return s;
    }

    std::string set(const std::vector<set_clause>& v)
    {
        std::string s;
        for (size_t i = 0; i < v.size(); ++i)
        {
            const set_clause& c = v[i];
            s += i ? ", " : "";
            if (c.columns.size() == 1)
                s += ident(c.columns[0]) + indirection(c.indirection[0]);
            else
            {
                s += "(";
                for (size_t k = 0; k < c.columns.size(); ++k)
                    s += (k ? ", " : "") + ident(c.columns[k]) + indirection(c.indirection[k]);
                s += ")";
            }
            s += " = " + e(*c.value);
        }
        return s;
    }

    // An index's or an EXCLUDE's elements, each with its operator after it (`ops`) for the latter.
    std::string index_elems(const std::vector<index_elem>& v, const std::vector<std::string>* ops = nullptr)
    {
        std::string s = "(";
        for (size_t i = 0; i < v.size(); ++i)
        {
            const index_elem& x = v[i];
            s += i ? ", " : "";
            if (!x.column.empty())
                s += ident(x.column);
            else if (x.e->kind == expr_kind::func && !static_cast<const func_call&>(*x.e).over)
            {
                bool p = false;
                s += value_function(static_cast<const func_call&>(*x.e), p) ? "(" + e(*x.e) + ")" : e(*x.e);
            }
            else
                s += "(" + e(*x.e) + ")";
            if (!x.collation.parts.empty())
                s += " COLLATE " + name(x.collation);
            if (!x.opclass.parts.empty())
                s += " " + name(x.opclass) + (x.opclass_options.empty() ? std::string() : reloptions(x.opclass_options));
            if (x.d == sort_by::dir::asc)
                s += " ASC";
            else if (x.d == sort_by::dir::desc)
                s += " DESC";
            if (x.n != sort_by::nulls::none)
                s += x.n == sort_by::nulls::first ? " NULLS FIRST" : " NULLS LAST";
            if (ops && i < ops->size())
                s += " WITH " + (*ops)[i];
        }
        return s + ")";
    }

    static const char* action(constraint::action a)
    {
        switch (a)
        {
        case constraint::action::no_action: return "NO ACTION";
        case constraint::action::restrict: return "RESTRICT";
        case constraint::action::cascade: return "CASCADE";
        case constraint::action::set_null: return "SET NULL";
        case constraint::action::set_default: return "SET DEFAULT";
        case constraint::action::none: break;
        }
        return "NO ACTION";
    }

    std::string index_params(const constraint& c)
    {
        std::string s;
        if (!c.include.empty())
            s += " INCLUDE (" + names(c.include) + ")";
        if (!c.with.empty())
            s += " WITH " + reloptions(c.with);
        if (!c.tablespace.empty())
            s += " USING INDEX TABLESPACE " + ident(c.tablespace);
        return s;
    }

    std::string con(const constraint& c, bool table)
    {
        std::string s = c.name.empty() ? std::string() : "CONSTRAINT " + ident(c.name) + " ";
        switch (c.t)
        {
        case constraint::type::null: s += "NULL"; break;
        case constraint::type::not_null:
            s += "NOT NULL";
            if (table)
                s += " " + ident(c.columns[0]);
            else if (c.no_inherit)
                s += " NO INHERIT";
            break;
        case constraint::type::default_: s += "DEFAULT " + e(*c.e); break;
        case constraint::type::check:
            s += "CHECK (" + e(*c.e) + ")";
            if (!table && c.no_inherit)
                s += " NO INHERIT";
            break;
        case constraint::type::unique:
        case constraint::type::primary_key:
            s += c.t == constraint::type::unique ? "UNIQUE" : "PRIMARY KEY";
            if (c.nulls_not_distinct)
                s += " NULLS NOT DISTINCT";
            if (!c.using_index.empty())
                s += " USING INDEX " + ident(c.using_index);
            else if (table)
                s += " (" + names(c.columns) + ")";
            s += index_params(c);
            break;
        case constraint::type::foreign_key:
            if (table)
                s += "FOREIGN KEY (" + names(c.columns) + ") ";
            s += "REFERENCES " + name(c.ref_table);
            if (!c.ref_columns.empty())
                s += " (" + names(c.ref_columns) + ")";
            if (c.m == constraint::match::full)
                s += " MATCH FULL";
            else if (c.m == constraint::match::partial)
                s += " MATCH PARTIAL";
            if (c.on_delete != constraint::action::none)
            {
                s += std::string(" ON DELETE ") + action(c.on_delete);
                if (!c.on_delete_columns.empty())
                    s += " (" + names(c.on_delete_columns) + ")";
            }
            if (c.on_update != constraint::action::none)
                s += std::string(" ON UPDATE ") + action(c.on_update);
            break;
        case constraint::type::generated:
            s += "GENERATED ALWAYS AS (" + e(*c.e) + (c.stored ? ") STORED" : ") VIRTUAL");
            break;
        case constraint::type::identity:
            s += c.always ? "GENERATED ALWAYS AS IDENTITY" : "GENERATED BY DEFAULT AS IDENTITY";
            if (!c.identity.items.empty())
                s += " (" + seq(c.identity).substr(1) + ")";
            break;
        case constraint::type::collate: s += "COLLATE " + name(c.collation); break;
        case constraint::type::on_update: s += "ON UPDATE " + e(*c.e); break;
        case constraint::type::exclude:
            s += "EXCLUDE USING " + ident(c.method) + " " + index_elems(c.exclude, &c.exclude_ops) + index_params(c);
            if (c.e)
                s += " WHERE (" + e(*c.e) + ")";
            break;
        }
        if (c.deferrable)
            s += " DEFERRABLE";
        if (c.initially_deferred)
            s += " INITIALLY DEFERRED";
        if (c.not_enforced)
            s += " NOT ENFORCED";
        if (table && c.not_valid)
            s += " NOT VALID";
        if (table && c.no_inherit)
            s += " NO INHERIT";
        return s;
    }

    std::string column(const column_def& c)
    {
        std::string s = ident(c.name) + " " + to_sql(c.type);
        for (const constraint& x : c.constraints)
            s += " " + con(x, false);
        return s;
    }

    std::string modes(const transaction_statement& t)
    {
        std::string s;
        const auto add = [&](const std::string& m) { s += (s.empty() ? " " : ", ") + m; };
        if (!t.isolation.empty())
        {
            std::string i = t.isolation;
            for (char& c : i)
                c = static_cast<char>(c >= 'a' && c <= 'z' ? c - 32 : c);
            add("ISOLATION LEVEL " + i);
        }
        if (t.access != transaction_statement::rw::none)
            add(t.access == transaction_statement::rw::read_only ? "READ ONLY" : "READ WRITE");
        if (t.deferrable != transaction_statement::deferrable_::none)
            add(t.deferrable == transaction_statement::deferrable_::yes ? "DEFERRABLE" : "NOT DEFERRABLE");
        return s;
    }

    std::string set_value(const expr& v)
    {
        if (v.kind == expr_kind::constant)
        {
            const auto& c = static_cast<const constant&>(v);
            return c.t == constant::type::string ? literal(c.value) : c.value;
        }
        // INTERVAL 'x' [fields] for SET TIME ZONE
        const auto& c = static_cast<const cast_expr&>(v);
        const std::string& lit = static_cast<const constant&>(*c.arg).value;
        if (!c.type.interval_fields.empty())
        {
            std::string s = "INTERVAL " + literal(lit) + " " + c.type.interval_fields;
            if (!c.type.mods.empty())
                s += "(" + e(*c.type.mods[0]) + ")";
            return s;
        }
        return "INTERVAL" + (c.type.mods.empty() ? std::string() : "(" + e(*c.type.mods[0]) + ")") + " " + literal(lit);
    }

    // ALTER TYPE's command on a composite type's attribute.
    std::string attribute_cmd(const alter_table_cmd& c)
    {
        using T = alter_table_cmd::type;
        const std::string behavior = c.cascade ? " CASCADE" : "";
        switch (c.t)
        {
        case T::add_column: return "ADD ATTRIBUTE " + column(c.column) + behavior;
        case T::drop_column:
            return std::string("DROP ATTRIBUTE ") + (c.if_exists ? "IF EXISTS " : "") + ident(c.name) + behavior;
        case T::rename_column: return "RENAME ATTRIBUTE " + ident(c.name) + " TO " + ident(c.new_name) + behavior;
        default:
            return "ALTER ATTRIBUTE " + ident(c.name) + " TYPE " + to_sql(c.new_type) +
                   (c.collation.parts.empty() ? std::string() : " COLLATE " + name(c.collation)) + behavior;
        }
    }

    std::string alter_cmd(const alter_table_cmd& c)
    {
        using T = alter_table_cmd::type;
        const std::string col = "ALTER COLUMN " + (c.text == "#" ? c.name : ident(c.name));
        switch (c.t)
        {
        case T::add_column: return std::string("ADD COLUMN ") + (c.if_not_exists ? "IF NOT EXISTS " : "") + column(c.column);
        case T::drop_column:
            return std::string("DROP COLUMN ") + (c.if_exists ? "IF EXISTS " : "") + ident(c.name) + (c.cascade ? " CASCADE" : "");
        case T::alter_type:
        {
            std::string s = col + " TYPE " + to_sql(c.new_type);
            if (!c.collation.parts.empty())
                s += " COLLATE " + name(c.collation);
            if (c.e)
                s += " USING " + e(*c.e);
            return s;
        }
        case T::set_default: return col + " SET DEFAULT " + e(*c.e);
        case T::drop_default: return col + " DROP DEFAULT";
        case T::set_on_update: return col + " SET ON UPDATE " + e(*c.e);
        case T::drop_on_update: return col + " DROP ON UPDATE";
        case T::set_not_null: return col + " SET NOT NULL";
        case T::drop_not_null: return col + " DROP NOT NULL";
        case T::add_identity:
            return col + (c.always ? " ADD GENERATED ALWAYS AS IDENTITY" : " ADD GENERATED BY DEFAULT AS IDENTITY") +
                   (c.identity.items.empty() ? std::string() : " (" + seq(c.identity).substr(1) + ")");
        case T::set_identity:
        {
            std::string s = col;
            for (const option& o : c.identity.items)
            {
                if (o.name == "generated")
                {
                    s += o.value == "always" ? " SET GENERATED ALWAYS" : " SET GENERATED BY DEFAULT";
                    continue;
                }
                sequence_options one;
                one.items.push_back(o);
                s += o.name == "restart" ? seq(one) : " SET" + seq(one);
            }
            return s;
        }
        case T::drop_identity: return col + " DROP IDENTITY" + (c.if_exists ? " IF EXISTS" : "");
        case T::drop_expression: return col + " DROP EXPRESSION" + (c.if_exists ? " IF EXISTS" : "");
        case T::set_statistics: return col + " SET STATISTICS " + static_cast<const constant&>(*c.e).value;
        case T::add_constraint: return "ADD " + con(c.con, true);
        case T::drop_constraint:
            return std::string("DROP CONSTRAINT ") + (c.if_exists ? "IF EXISTS " : "") + ident(c.name) + (c.cascade ? " CASCADE" : "");
        case T::validate_constraint: return "VALIDATE CONSTRAINT " + ident(c.name);
        case T::rename_column: return "RENAME COLUMN " + ident(c.name) + " TO " + ident(c.new_name);
        case T::rename_constraint: return "RENAME CONSTRAINT " + ident(c.name) + " TO " + ident(c.new_name);
        case T::rename_table: return "RENAME TO " + ident(c.new_name);
        case T::set_schema: return "SET SCHEMA " + ident(c.name);
        case T::owner_to: return "OWNER TO " + role(c.owner);
        case T::set_options:
        case T::reset_options:
            return (c.name.empty() ? std::string() : col + " ") + (c.t == T::set_options ? "SET " : "RESET ") + reloptions(c.options);
        case T::replica_identity:
            return c.text == "using index" ? "REPLICA IDENTITY USING INDEX " + ident(c.name) : "REPLICA IDENTITY " + c.text;
        case T::set_logged: return "SET LOGGED";
        case T::set_unlogged: return "SET UNLOGGED";
        case T::cluster_on: return "CLUSTER ON " + ident(c.name);
        case T::set_tablespace: return "SET TABLESPACE " + ident(c.name);
        case T::enable_trigger:
        case T::disable_trigger:
        {
            std::string s = c.t == T::enable_trigger ? "ENABLE " : "DISABLE ";
            const bool mode = c.text.starts_with("replica") || c.text.starts_with("always");
            if (mode)
                s += c.text.substr(0, c.text.find(' ')) + " ";
            s += "TRIGGER ";
            const std::string which = mode ? (c.text.find(' ') == std::string::npos ? "" : c.text.substr(c.text.find(' ') + 1)) : c.text;
            return s + (c.name.empty() ? which : ident(c.name));
        }
        case T::attach_partition: return "ATTACH PARTITION " + name(c.target) + (c.text.empty() ? "" : " " + c.text);
        case T::detach_partition: return "DETACH PARTITION " + name(c.target) + (c.text.empty() ? "" : " " + c.text);
        case T::set_without_cluster: return "SET WITHOUT CLUSTER";
        case T::set_without_oids: return "SET WITHOUT OIDS";
        case T::alter_constraint:
        {
            std::string s = "ALTER CONSTRAINT " + ident(c.name);
            s += c.con.deferrable ? " DEFERRABLE" : " NOT DEFERRABLE";
            s += c.con.initially_deferred ? " INITIALLY DEFERRED" : " INITIALLY IMMEDIATE";
            s += c.con.not_enforced ? " NOT ENFORCED" : " ENFORCED";
            if (c.con.no_inherit)
                s += " NO INHERIT";
            return s;
        }
        case T::row_security:
        {
            std::string w = c.text;
            for (char& ch : w)
                ch = static_cast<char>(ch >= 'a' && ch <= 'z' ? ch - 32 : ch);
            return w + " ROW LEVEL SECURITY";
        }
        case T::set_storage: return col + " SET STORAGE " + ident(c.text);
        case T::set_compression: return col + " SET COMPRESSION " + ident(c.text);
        case T::inherit: return "INHERIT " + name(c.target);
        case T::no_inherit: return "NO INHERIT " + name(c.target);
        }
        return std::string();
    }

    std::string stmt(const statement& st)
    {
        switch (st.kind)
        {
        case stmt_kind::select: return select(*static_cast<const select_statement&>(st).select);
        case stmt_kind::insert:
        {
            const auto& s = static_cast<const insert_statement&>(st);
            std::string q = (s.with ? with(*s.with) : std::string()) + "INSERT INTO " + name(s.table);
            if (!s.alias.empty())
                q += " AS " + ident(s.alias);
            if (!s.columns.empty())
            {
                q += " (";
                for (size_t i = 0; i < s.columns.size(); ++i)
                    q += (i ? ", " : "") + ident(s.columns[i]) +
                         (i < s.column_indirection.size() ? indirection(s.column_indirection[i]) : std::string());
                q += ")";
            }
            if (s.over != insert_statement::overriding::none)
                q += s.over == insert_statement::overriding::system ? " OVERRIDING SYSTEM VALUE" : " OVERRIDING USER VALUE";
            q += s.default_values ? " DEFAULT VALUES" : " " + select(*s.source);
            if (s.conflict)
            {
                const on_conflict& c = *s.conflict;
                q += " ON CONFLICT";
                if (!c.target.empty())
                {
                    q += " " + index_elems(c.target);
                    if (c.target_where)
                        q += " WHERE " + e(*c.target_where);
                }
                else if (!c.constraint.empty())
                    q += " ON CONSTRAINT " + ident(c.constraint);
                if (c.do_update)
                {
                    q += " DO UPDATE SET " + set(c.set);
                    if (c.where)
                        q += " WHERE " + e(*c.where);
                }
                else if (c.do_select)
                {
                    q += " DO SELECT";
                    if (c.lock)
                        q += *c.lock == locking::strength::update          ? " FOR UPDATE"
                             : *c.lock == locking::strength::no_key_update ? " FOR NO KEY UPDATE"
                             : *c.lock == locking::strength::share         ? " FOR SHARE"
                                                                           : " FOR KEY SHARE";
                    if (c.where)
                        q += " WHERE " + e(*c.where);
                }
                else
                    q += " DO NOTHING";
            }
            return q + returning(s.returning);
        }
        case stmt_kind::update:
        {
            const auto& s = static_cast<const update_statement&>(st);
            std::string q = (s.with ? with(*s.with) : std::string()) + "UPDATE " + (s.only ? "ONLY " : "") + name(s.table);
            if (!s.alias.empty())
                q += " AS " + ident(s.alias);
            q += " SET " + set(s.set);
            if (!s.from.empty())
                q += " FROM " + from_list(s.from);
            if (!s.current_of.empty())
                q += " WHERE CURRENT OF " + ident(s.current_of);
            else if (s.where)
                q += " WHERE " + e(*s.where);
            return q + returning(s.returning);
        }
        case stmt_kind::delete_:
        {
            const auto& s = static_cast<const delete_statement&>(st);
            std::string q = (s.with ? with(*s.with) : std::string()) + "DELETE FROM " + (s.only ? "ONLY " : "") + name(s.table);
            if (!s.alias.empty())
                q += " AS " + ident(s.alias);
            if (!s.using_.empty())
                q += " USING " + from_list(s.using_);
            if (!s.current_of.empty())
                q += " WHERE CURRENT OF " + ident(s.current_of);
            else if (s.where)
                q += " WHERE " + e(*s.where);
            return q + returning(s.returning);
        }
        case stmt_kind::copy:
        {
            const auto& s = static_cast<const copy_statement&>(st);
            std::string q = "COPY ";
            if (s.query)
                q += "(" + select(*s.query) + ")";
            else if (s.dml)
                q += "(" + stmt(*s.dml) + ")";
            else
            {
                q += name(s.table);
                if (!s.columns.empty())
                    q += " (" + names(s.columns) + ")";
            }
            q += s.from ? " FROM " : " TO ";
            if (s.w == copy_statement::where_::stdio)
                q += s.from ? "STDIN" : "STDOUT";
            else
                q += (s.w == copy_statement::where_::program ? "PROGRAM " : "") + literal(s.file);
            if (!s.options.empty())
                q += " " + generic(s.options);
            if (s.where)
                q += " WHERE " + e(*s.where);
            return q;
        }
        case stmt_kind::create_table:
        {
            const auto& s = static_cast<const create_table_statement&>(st);
            std::string q = "CREATE ";
            if (s.p == create_table_statement::persistence::temp)
                q += "TEMPORARY ";
            else if (s.p == create_table_statement::persistence::unlogged)
                q += "UNLOGGED ";
            q += "TABLE ";
            if (s.if_not_exists)
                q += "IF NOT EXISTS ";
            q += name(s.name);
            if (!s.partition_of.parts.empty())
            {
                q += " PARTITION OF " + name(s.partition_of);
                if (!s.columns.empty() || !s.constraints.empty())
                {
                    q += " (";
                    bool first = true;
                    for (const column_def& c : s.columns)
                    {
                        q += (first ? "" : ", ") + ident(c.name) + " WITH OPTIONS";
                        for (const constraint& x : c.constraints)
                            q += " " + con(x, false);
                        first = false;
                    }
                    for (const constraint& c : s.constraints)
                        q += (first ? "" : ", ") + con(c, true), first = false;
                    q += ")";
                }
                q += " " + s.partition_bound;
            }
            else if (s.as_query || s.as_execute)
            {
                if (!s.columns.empty())
                {
                    q += " (";
                    for (size_t i = 0; i < s.columns.size(); ++i)
                        q += (i ? ", " : "") + ident(s.columns[i].name);
                    q += ")";
                }
            }
            else
            {
                q += " (";
                bool first = true;
                const auto sep = [&] {
                    q += first ? "" : ", ";
                    first = false;
                };
                for (const column_def& c : s.columns)
                    sep(), q += column(c);
                for (const auto& [t, how] : s.like)
                    sep(), q += "LIKE " + name(t) + (how.empty() ? "" : " " + how);
                for (const constraint& c : s.constraints)
                    sep(), q += con(c, true);
                q += ")";
            }
            if (!s.inherits.empty())
            {
                q += " INHERITS (";
                for (size_t i = 0; i < s.inherits.size(); ++i)
                    q += (i ? ", " : "") + name(s.inherits[i]);
                q += ")";
            }
            if (!s.partition_by.empty())
                q += " PARTITION BY " + s.partition_by;
            if (!s.access_method.empty())
                q += " USING " + ident(s.access_method);
            if (!s.with.empty())
                q += " WITH " + reloptions(s.with);
            static const char* commit[] = {"", " ON COMMIT PRESERVE ROWS", " ON COMMIT DELETE ROWS", " ON COMMIT DROP"};
            q += commit[static_cast<int>(s.commit)];
            if (!s.tablespace.empty())
                q += " TABLESPACE " + ident(s.tablespace);
            if (s.as_query || s.as_execute)
            {
                q += " AS " + (s.as_query ? select(*s.as_query) : stmt(*s.as_execute));
                if (s.with_no_data)
                    q += " WITH NO DATA";
            }
            return q;
        }
        case stmt_kind::create_index:
        {
            const auto& s = static_cast<const create_index_statement&>(st);
            std::string q = s.unique ? "CREATE UNIQUE INDEX " : "CREATE INDEX ";
            if (s.concurrently)
                q += "CONCURRENTLY ";
            if (s.if_not_exists)
                q += "IF NOT EXISTS ";
            if (!s.name.empty())
                q += ident(s.name) + " ";
            q += "ON " + std::string(s.only ? "ONLY " : "") + name(s.table);
            if (!s.method.empty())
                q += " USING " + ident(s.method);
            q += " " + index_elems(s.elems);
            if (!s.include.empty())
                q += " INCLUDE (" + names(s.include) + ")";
            if (s.nulls_not_distinct)
                q += " NULLS NOT DISTINCT";
            if (!s.with.empty())
                q += " WITH " + reloptions(s.with);
            if (!s.tablespace.empty())
                q += " TABLESPACE " + ident(s.tablespace);
            if (s.where)
                q += " WHERE " + e(*s.where);
            return q;
        }
        case stmt_kind::create_sequence:
        {
            const auto& s = static_cast<const create_sequence_statement&>(st);
            return std::string("CREATE ") + (s.temp ? "TEMPORARY " : s.unlogged ? "UNLOGGED " : "") + "SEQUENCE " +
                   (s.if_not_exists ? "IF NOT EXISTS " : "") + name(s.name) + seq(s.options);
        }
        case stmt_kind::alter_sequence:
        {
            const auto& s = static_cast<const alter_sequence_statement&>(st);
            return std::string("ALTER SEQUENCE ") + (s.if_exists ? "IF EXISTS " : "") + name(s.name) + seq(s.options);
        }
        case stmt_kind::create_view:
        {
            const auto& s = static_cast<const create_view_statement&>(st);
            std::string q = "CREATE ";
            if (s.or_replace)
                q += "OR REPLACE ";
            if (s.temp)
                q += "TEMPORARY ";
            if (s.recursive)
                q += "RECURSIVE ";
            q += s.materialized ? "MATERIALIZED VIEW " : "VIEW ";
            if (s.if_not_exists)
                q += "IF NOT EXISTS ";
            q += name(s.name);
            if (!s.columns.empty())
                q += " (" + names(s.columns) + ")";
            if (!s.with.empty())
                q += " WITH " + reloptions(s.with);
            q += " AS " + select(*s.query);
            if (s.check_option == create_view_statement::check::local)
                q += " WITH LOCAL CHECK OPTION";
            else if (s.check_option == create_view_statement::check::cascaded)
                q += " WITH CASCADED CHECK OPTION";
            if (s.with_no_data)
                q += " WITH NO DATA";
            return q;
        }
        case stmt_kind::create_schema:
        {
            const auto& s = static_cast<const create_schema_statement&>(st);
            std::string q = std::string("CREATE SCHEMA ") + (s.if_not_exists ? "IF NOT EXISTS " : "");
            if (!s.name.empty())
                q += ident(s.name);
            if (!s.authorization.empty())
                q += (s.name.empty() ? "AUTHORIZATION " : " AUTHORIZATION ") + ident(s.authorization);
            for (const auto& x : s.elements)
                q += " " + stmt(*x);
            return q;
        }
        case stmt_kind::publication:
        {
            const auto& s = static_cast<const publication_statement&>(st);
            using act = publication_statement::act;
            std::string q = (s.a == act::create ? "CREATE PUBLICATION " : "ALTER PUBLICATION ") + ident(s.name);
            if (s.a == act::rename)
                return q + " RENAME TO " + ident(s.new_name);
            if (s.a == act::owner)
                return q + " OWNER TO " + role(s.owner);
            if (s.a == act::add || s.a == act::set || s.a == act::drop)
                q += s.a == act::add ? " ADD" : s.a == act::set ? " SET" : " DROP";
            else if (s.all_tables || s.all_sequences)
                q += s.all_tables && s.all_sequences ? " FOR ALL TABLES, ALL SEQUENCES"
                     : s.all_tables                  ? " FOR ALL TABLES"
                                                     : " FOR ALL SEQUENCES";
            else if (!s.objects.empty())
                q += " FOR";
            for (size_t i = 0; i < s.objects.size(); ++i)
            {
                const publication_object& o = s.objects[i];
                q += i ? ", " : " ";
                q += o.schema ? "TABLES IN SCHEMA " : "TABLE ";
                if (o.only)
                    q += "ONLY ";
                q += o.name.parts.empty() ? std::string("CURRENT_SCHEMA") : name(o.name);
                if (!o.columns.empty())
                {
                    q += " (";
                    for (size_t c = 0; c < o.columns.size(); ++c)
                        q += (c ? ", " : "") + ident(o.columns[c]);
                    q += ")";
                }
                if (o.where)
                    q += " WHERE (" + e(*o.where) + ")";
            }
            if (!s.options.empty())
            {
                q += s.a == act::options ? " SET (" : " WITH (";
                for (size_t i = 0; i < s.options.size(); ++i)
                {
                    const option& o = s.options[i];
                    q += (i ? ", " : "") + o.name;
                    if (o.k == option::kind::string)
                        q += " = " + literal(o.value);
                    else if (o.k != option::kind::none)
                        q += " = " + o.value;
                }
                q += ")";
            }
            return q;
        }
        case stmt_kind::create_extension:
        {
            const auto& s = static_cast<const create_extension_statement&>(st);
            std::string q = std::string("CREATE EXTENSION ") + (s.if_not_exists ? "IF NOT EXISTS " : "") + ident(s.name);
            if (!s.schema.empty())
                q += " SCHEMA " + ident(s.schema);
            if (!s.version.empty())
                q += " VERSION " + literal(s.version);
            if (s.cascade)
                q += " CASCADE";
            return q;
        }
        case stmt_kind::alter_table:
        {
            const auto& s = static_cast<const alter_table_statement&>(st);
            static const char* obj[] = {"TABLE", "INDEX", "VIEW", "MATERIALIZED VIEW", "SEQUENCE", "FOREIGN TABLE", "TYPE"};
            std::string q = std::string("ALTER ") + obj[static_cast<int>(s.obj)] + " " + (s.if_exists ? "IF EXISTS " : "") +
                            (s.only ? "ONLY " : "") + name(s.name);
            for (size_t i = 0; i < s.cmds.size(); ++i)
                q += (i ? ", " : " ") + (s.obj == alter_table_statement::object::type ? attribute_cmd(s.cmds[i])
                                                                                        : alter_cmd(s.cmds[i]));
            return q;
        }
        case stmt_kind::alter_rename:
        {
            const auto& s = static_cast<const alter_rename_statement&>(st);
            if (s.object == "trigger")
                return "ALTER TRIGGER " + name(s.name) + " ON " + name(s.on) + " RENAME TO " + ident(s.new_name);
            const std::string what = s.object == "collation" ? "ALTER COLLATION " : "ALTER SCHEMA ";
            if (s.owner)
                return what + name(s.name) + " OWNER TO " + role(*s.owner);
            if (s.refresh_version)
                return what + name(s.name) + " REFRESH VERSION";
            if (!s.new_schema.empty())
                return what + name(s.name) + " SET SCHEMA " + ident(s.new_schema);
            return what + name(s.name) + " RENAME TO " + ident(s.new_name);
        }
        case stmt_kind::drop:
        {
            const auto& s = static_cast<const drop_statement&>(st);
            std::string o = s.object;
            for (char& c : o)
                c = static_cast<char>(c >= 'a' && c <= 'z' ? c - 32 : c);
            std::string q = "DROP " + o + (s.concurrently ? " CONCURRENTLY" : "") + (s.if_exists ? " IF EXISTS " : " ");
            const std::string tail = s.cascade ? " CASCADE" : s.restrict ? " RESTRICT" : "";
            if (s.object == "cast" && !s.signatures.empty() && s.signatures[0] && s.signatures[0]->size() == 2)
                return q + "(" + to_sql((*s.signatures[0])[0]) + " AS " + to_sql((*s.signatures[0])[1]) + ")" + tail;
            if (s.object == "operator class" && !s.names.empty())
                return q + name(s.names[0]) + " USING " + ident(s.on.parts.empty() ? std::string() : s.on.parts[0]) + tail;
            if (s.object == "operator")
            {
                for (size_t i = 0; i < s.names.size() && i < s.signatures.size(); ++i)
                {
                    const auto& sig = *s.signatures[i];
                    q += (i ? ", " : "") + op_name(s.names[i]) + " (" +
                         (sig[0].name.parts.empty() ? std::string("NONE") : to_sql(sig[0])) + ", " + to_sql(sig[1]) + ")";
                }
                return q + tail;
            }
            for (size_t i = 0; i < s.names.size(); ++i)
            {
                q += (i ? ", " : "") + name(s.names[i]);
                if (i < s.signatures.size() && s.signatures[i])
                {
                    q += "(";
                    for (size_t k = 0; k < s.signatures[i]->size(); ++k)
                        q += (k ? ", " : "") + to_sql((*s.signatures[i])[k]);
                    q += ")";
                }
            }
            if (!s.on.parts.empty())
                q += " ON " + name(s.on);
            return q + (s.cascade ? " CASCADE" : s.restrict ? " RESTRICT" : "") + (s.force ? " WITH (FORCE)" : "");
        }
        case stmt_kind::create_database:
        {
            const auto& s = static_cast<const create_database_statement&>(st);
            std::string q = "CREATE DATABASE " + ident(s.name);
            for (const option& o : s.options)
            {
                std::string n = o.name == "connection_limit" ? "CONNECTION LIMIT" : o.name;
                for (char& c : n)
                    c = static_cast<char>(c >= 'a' && c <= 'z' ? c - 32 : c);
                q += " " + n + " " + (o.k == option::kind::string ? literal(o.value) : o.value);
            }
            return q;
        }
        case stmt_kind::vacuum:
        {
            const auto& s = static_cast<const vacuum_statement&>(st);
            if (s.cmd == vacuum_statement::command::reindex)
            {
                std::string q = "REINDEX";
                if (!s.options.empty())
                    q += " " + generic(s.options);
                std::string kind = s.target;
                for (char& c : kind)
                    c = static_cast<char>(c >= 'a' && c <= 'z' ? c - 32 : c);
                q += " " + kind;
                for (const auto& t : s.tables)
                    q += " " + name(t.first);
                return q;
            }
            if (s.cmd != vacuum_statement::command::vacuum)
            {
                const bool cluster = s.cmd == vacuum_statement::command::cluster;
                std::string q = cluster ? "CLUSTER" : "REPACK";
                if (!s.options.empty())
                    q += " " + generic(s.options);
                for (const auto& [t, cols] : s.tables)
                {
                    q += " " + name(t);
                    for (size_t k = 0; k < cols.size(); ++k)
                        q += (k ? ", " : " (") + ident(cols[k]) + (k + 1 == cols.size() ? ")" : "");
                }
                if (s.index && (!cluster || !s.index->empty()))
                    q += cluster ? " USING " + ident(*s.index)
                                 : " USING INDEX" + (s.index->empty() ? std::string() : " " + ident(*s.index));
                return q;
            }
            std::string q = s.vacuum ? "VACUUM" : "ANALYZE";
            if (s.vacuum)
            {
                std::string opts;
                for (const auto& [on, w] : {std::pair{s.full, "FULL"}, std::pair{s.freeze, "FREEZE"},
                                            std::pair{s.verbose, "VERBOSE"}, std::pair{s.analyze, "ANALYZE"}})
                    if (on)
                        opts += (opts.empty() ? "" : ", ") + std::string(w);
                if (!opts.empty())
                    q += " (" + opts + ")";
            }
            else if (s.verbose)
                q += " VERBOSE";
            for (size_t i = 0; i < s.tables.size(); ++i)
            {
                q += (i ? ", " : " ") + name(s.tables[i].first);
                if (!s.tables[i].second.empty())
                {
                    q += " (";
                    for (size_t k = 0; k < s.tables[i].second.size(); ++k)
                        q += (k ? ", " : "") + ident(s.tables[i].second[k]);
                    q += ")";
                }
            }
            return q;
        }
        case stmt_kind::truncate:
        {
            const auto& s = static_cast<const truncate_statement&>(st);
            std::string q = std::string("TRUNCATE ") + (s.only ? "ONLY " : "");
            for (size_t i = 0; i < s.tables.size(); ++i)
                q += (i ? ", " : "") + name(s.tables[i]);
            return q + (s.restart_identity ? " RESTART IDENTITY" : "") + (s.cascade ? " CASCADE" : "");
        }
        case stmt_kind::transaction:
        {
            const auto& s = static_cast<const transaction_statement&>(st);
            using T = transaction_statement::type;
            switch (s.t)
            {
            case T::begin: return "BEGIN" + modes(s);
            case T::start: return "START TRANSACTION" + modes(s);
            case T::commit: return s.chain ? "COMMIT AND CHAIN" : "COMMIT";
            case T::rollback: return s.chain ? "ROLLBACK AND CHAIN" : "ROLLBACK";
            case T::savepoint: return "SAVEPOINT " + ident(s.savepoint);
            case T::release: return "RELEASE SAVEPOINT " + ident(s.savepoint);
            case T::rollback_to: return "ROLLBACK TO SAVEPOINT " + ident(s.savepoint);
            case T::prepare: return "PREPARE TRANSACTION " + literal(s.savepoint);
            case T::commit_prepared: return "COMMIT PREPARED " + literal(s.savepoint);
            case T::rollback_prepared: return "ROLLBACK PREPARED " + literal(s.savepoint);
            }
            return "BEGIN";
        }
        case stmt_kind::set:
        {
            const auto& s = static_cast<const set_statement&>(st);
            if (s.transaction)
                return std::string(s.characteristics ? "SET SESSION CHARACTERISTICS AS TRANSACTION" : "SET TRANSACTION") +
                       modes(*s.transaction);
            std::string q = s.s == set_statement::scope::local ? "SET LOCAL " : "SET ";
            if (s.name == "timezone" && s.values.size() == 1 && s.values[0]->kind == expr_kind::cast)
                return q + "TIME ZONE " + set_value(*s.values[0]);
            q += dotted_text(s.name);
            if (s.from_current)
                return q + " FROM CURRENT";
            if (s.to_default)
                return q + " TO DEFAULT";
            q += " TO ";
            for (size_t i = 0; i < s.values.size(); ++i)
                q += (i ? ", " : "") + set_value(*s.values[i]);
            return q;
        }
        case stmt_kind::reset:
        {
            const auto& s = static_cast<const reset_statement&>(st);
            return "RESET " + (s.name.empty() ? std::string("ALL") : dotted_text(s.name));
        }
        case stmt_kind::show:
        {
            const auto& s = static_cast<const show_statement&>(st);
            return "SHOW " + (s.name == "all" ? std::string("ALL") : dotted_text(s.name));
        }
        case stmt_kind::explain:
        {
            const auto& s = static_cast<const explain_statement&>(st);
            return "EXPLAIN " + (s.options.empty() ? std::string() : generic(s.options) + " ") + stmt(*s.stmt);
        }
        case stmt_kind::prepare:
        {
            const auto& s = static_cast<const prepare_statement&>(st);
            std::string q = "PREPARE " + ident(s.name);
            if (!s.types.empty())
            {
                q += " (";
                for (size_t i = 0; i < s.types.size(); ++i)
                    q += (i ? ", " : "") + to_sql(s.types[i]);
                q += ")";
            }
            return q + " AS " + stmt(*s.stmt);
        }
        case stmt_kind::execute:
        {
            const auto& s = static_cast<const execute_statement&>(st);
            return "EXECUTE " + ident(s.name) + (s.params.empty() ? std::string() : " (" + list(s.params) + ")");
        }
        case stmt_kind::declare_cursor:
        {
            const auto& s = static_cast<const declare_cursor_statement&>(st);
            return "DECLARE " + ident(s.name) + (s.binary ? " BINARY" : "") + (s.scroll ? " SCROLL" : "") +
                   (s.no_scroll ? " NO SCROLL" : "") + " CURSOR" + (s.hold ? " WITH HOLD" : "") + " FOR " +
                   stmt(*s.query);
        }
        case stmt_kind::fetch:
        {
            const auto& s = static_cast<const fetch_statement&>(st);
            using D = fetch_statement::dir;
            std::string q = s.move ? "MOVE " : "FETCH ";
            if (s.d == D::absolute || s.d == D::relative)
                q += (s.d == D::absolute ? "ABSOLUTE " : "RELATIVE ") + std::to_string(s.count);
            else
                q += (s.d == D::backward ? "BACKWARD " : "FORWARD ") + (s.all ? std::string("ALL") : std::to_string(s.count));
            return q + " FROM " + ident(s.name);
        }
        case stmt_kind::refresh_matview:
        {
            const auto& s = static_cast<const refresh_statement&>(st);
            return std::string("REFRESH MATERIALIZED VIEW ") + (s.concurrently ? "CONCURRENTLY " : "") + name(s.name) +
                   (s.no_data ? " WITH NO DATA" : "");
        }
        case stmt_kind::create_function:
        {
            const auto& s = static_cast<const create_function_statement&>(st);
            std::string q = std::string("CREATE ") + (s.or_replace ? "OR REPLACE " : "") +
                            (s.procedure ? "PROCEDURE " : "FUNCTION ") + name(s.name) + "(";
            bool first = true;
            for (const function_arg& a : s.args)
            {
                if (s.returns_table && a.m == function_arg::mode::out)
                    continue;
                static const char* modes[] = {"", "OUT ", "INOUT ", "VARIADIC "};
                q += (first ? "" : ", ") + std::string(modes[static_cast<int>(a.m)]) +
                     (a.name.empty() ? "" : ident(a.name) + " ") + to_sql(a.type) +
                     (a.default_ ? " DEFAULT " + to_sql(*a.default_) : std::string());
                first = false;
            }
            q += ")";
            if (s.returns_table)
            {
                q += " RETURNS TABLE(";
                first = true;
                for (const function_arg& a : s.args)
                    if (a.m == function_arg::mode::out)
                    {
                        q += (first ? "" : ", ") + ident(a.name) + " " + to_sql(a.type);
                        first = false;
                    }
                q += ")";
            }
            else if (s.returns)
                q += " RETURNS " + to_sql(*s.returns);
            if (!s.language.empty())
                q += " LANGUAGE " + ident(s.language);
            if (s.volatility)
                q += s.volatility == 'i' ? " IMMUTABLE" : s.volatility == 's' ? " STABLE" : " VOLATILE";
            if (s.strict >= 0)
                q += s.strict ? " STRICT" : " CALLED ON NULL INPUT";
            if (s.security_definer >= 0)
                q += s.security_definer ? " SECURITY DEFINER" : " SECURITY INVOKER";
            if (s.leakproof >= 0)
                q += s.leakproof ? " LEAKPROOF" : " NOT LEAKPROOF";
            if (!s.parallel.empty())
                q += " PARALLEL " + s.parallel;
            for (const auto& [n, v] : s.set)
                q += " SET " + n + (v == "FROM CURRENT" ? " " : " TO ") + v;
            if (s.body)
                q += " AS " + literal(*s.body);
            if (!s.sql_body.empty())
                q += " " + s.sql_body;
            return q;
        }
        case stmt_kind::alter_function:
        {
            const auto& s = static_cast<const alter_function_statement&>(st);
            using A = alter_function_statement::action;
            std::string q = std::string(s.procedure ? "ALTER PROCEDURE " : "ALTER FUNCTION ") + name(s.name);
            if (s.signature)
            {
                q += "(";
                for (size_t k = 0; k < s.signature->size(); ++k)
                    q += (k ? ", " : "") + to_sql((*s.signature)[k]);
                q += ")";
            }
            switch (s.act)
            {
            case A::owner: return q + " OWNER TO " + role(*s.owner);
            case A::rename: return q + " RENAME TO " + ident(s.new_name);
            case A::set_schema: return q + " SET SCHEMA " + ident(s.new_name);
            }
            return q;
        }
        case stmt_kind::create_trigger:
        {
            const auto& s = static_cast<const create_trigger_statement&>(st);
            using T = create_trigger_statement::timing;
            std::string q = std::string("CREATE ") + (s.or_replace ? "OR REPLACE " : "") +
                            (s.constraint ? "CONSTRAINT " : "") + "TRIGGER " + ident(s.name) +
                            (s.when_ == T::before ? " BEFORE" : s.when_ == T::after ? " AFTER" : " INSTEAD OF");
            bool first = true;
            for (const auto& [bit, word] : {std::pair<int, const char*>{4, "INSERT"}, {8, "DELETE"}, {16, "UPDATE"},
                                            {32, "TRUNCATE"}})
                if (s.events & bit)
                {
                    q += std::string(first ? " " : " OR ") + word;
                    first = false;
                    if (bit == 16 && !s.update_columns.empty())
                        for (size_t i = 0; i < s.update_columns.size(); ++i)
                            q += (i ? ", " : " OF ") + ident(s.update_columns[i]);
                }
            q += " ON " + name(s.table);
            if (s.deferrable)
                q += " DEFERRABLE";
            if (s.initially_deferred)
                q += " INITIALLY DEFERRED";
            if (!s.referencing.empty())
            {
                q += " REFERENCING";
                for (const auto& [nw, n] : s.referencing)
                    q += std::string(nw ? " NEW" : " OLD") + " TABLE AS " + ident(n);
            }
            q += s.row ? " FOR EACH ROW" : " FOR EACH STATEMENT";
            if (s.when)
                q += " WHEN (" + to_sql(*s.when) + ")";
            q += " EXECUTE FUNCTION " + name(s.function) + "(";
            for (size_t i = 0; i < s.args.size(); ++i)
                q += (i ? ", " : "") + literal(s.args[i]);
            return q + ")";
        }
        case stmt_kind::policy:
        {
            const auto& s = static_cast<const policy_statement&>(st);
            std::string q = std::string(s.create ? "CREATE" : "ALTER") + " POLICY " + ident(s.name) + " ON " + name(s.table);
            if (!s.new_name.empty())
                return q + " RENAME TO " + ident(s.new_name);
            if (s.restrictive)
                q += " AS RESTRICTIVE";
            if (s.command != '*')
                q += s.command == 'r' ? " FOR SELECT" : s.command == 'a' ? " FOR INSERT" : s.command == 'w' ? " FOR UPDATE" : " FOR DELETE";
            if (s.roles)
                for (size_t i = 0; i < s.roles->size(); ++i)
                    q += (i ? ", " : " TO ") + role((*s.roles)[i]);
            if (s.using_)
                q += " USING (" + to_sql(*s.using_) + ")";
            if (s.check)
                q += " WITH CHECK (" + to_sql(*s.check) + ")";
            return q;
        }
        case stmt_kind::create_operator:
        {
            const auto& s = static_cast<const create_operator_statement&>(st);
            std::string q = "CREATE OPERATOR " + op_name(s.name) + " (FUNCTION = " + name(s.function);
            if (s.left)
                q += ", LEFTARG = " + to_sql(*s.left);
            if (s.right)
                q += ", RIGHTARG = " + to_sql(*s.right);
            if (!s.commutator.parts.empty())
                q += ", COMMUTATOR = " + op_name(s.commutator);
            if (!s.negator.parts.empty())
                q += ", NEGATOR = " + op_name(s.negator);
            if (!s.restrict_.parts.empty())
                q += ", RESTRICT = " + name(s.restrict_);
            if (!s.join.parts.empty())
                q += ", JOIN = " + name(s.join);
            return q + (s.hashes ? ", HASHES" : "") + (s.merges ? ", MERGES" : "") + ")";
        }
        case stmt_kind::create_opclass:
        {
            const auto& s = static_cast<const create_opclass_statement&>(st);
            std::string q = "CREATE OPERATOR CLASS " + name(s.name) + (s.is_default ? " DEFAULT" : "") + " FOR TYPE " +
                            to_sql(s.type) + " USING " + ident(s.method);
            if (!s.family.parts.empty())
                q += " FAMILY " + name(s.family);
            q += " AS ";
            using W = create_opclass_statement::item::what;
            for (size_t i = 0; i < s.items.size(); ++i)
            {
                const auto& it = s.items[i];
                q += i ? ", " : "";
                if (it.k == W::storage)
                {
                    q += "STORAGE " + to_sql(it.storage);
                    continue;
                }
                q += (it.k == W::op ? "OPERATOR " : "FUNCTION ") + std::to_string(it.number) + " " +
                     (it.k == W::op ? op_name(it.name) : name(it.name));
                if (it.types)
                {
                    q += "(";
                    for (size_t k = 0; k < it.types->size(); ++k)
                        q += (k ? ", " : "") + to_sql((*it.types)[k]);
                    q += ")";
                }
            }
            return q;
        }
        case stmt_kind::create_cast:
        {
            const auto& s = static_cast<const create_cast_statement&>(st);
            std::string q = "CREATE CAST (" + to_sql(s.source) + " AS " + to_sql(s.target) + ") ";
            using M = create_cast_statement::method;
            if (s.how == M::binary)
                q += "WITHOUT FUNCTION";
            else if (s.how == M::inout)
                q += "WITH INOUT";
            else
            {
                q += "WITH FUNCTION " + name(s.function);
                if (s.signature)
                {
                    q += "(";
                    for (size_t i = 0; i < s.signature->size(); ++i)
                        q += (i ? ", " : "") + to_sql((*s.signature)[i]);
                    q += ")";
                }
            }
            return q + (s.context == 'a' ? " AS ASSIGNMENT" : s.context == 'i' ? " AS IMPLICIT" : "");
        }
        case stmt_kind::create_collation:
        {
            const auto& s = static_cast<const create_collation_statement&>(st);
            std::string q = std::string("CREATE COLLATION ") + (s.if_not_exists ? "IF NOT EXISTS " : "") + name(s.name);
            if (s.from)
                return q + " FROM " + name(*s.from);
            q += " (";
            for (size_t i = 0; i < s.options.size(); ++i)
                q += (i ? ", " : "") + label(s.options[i].name) +
                     (s.options[i].k == option::kind::none ? "" : " = " + option_value(s.options[i]));
            return q + ")";
        }
        case stmt_kind::create_domain:
        {
            const auto& s = static_cast<const create_domain_statement&>(st);
            std::string q = "CREATE DOMAIN " + name(s.name) + " AS " + to_sql(s.type);
            for (const constraint& x : s.constraints)
                q += " " + con(x, false);
            return q;
        }
        case stmt_kind::alter_domain:
        {
            const auto& s = static_cast<const alter_domain_statement&>(st);
            using A = alter_domain_statement::action;
            std::string q = "ALTER DOMAIN " + name(s.name) + " ";
            switch (s.act)
            {
            case A::set_default: return q + "SET DEFAULT " + e(*s.value);
            case A::drop_default: return q + "DROP DEFAULT";
            case A::set_not_null: return q + "SET NOT NULL";
            case A::drop_not_null: return q + "DROP NOT NULL";
            case A::add_constraint: return q + "ADD " + con(s.con, false) + (s.con.not_valid ? " NOT VALID" : "");
            case A::drop_constraint:
                return q + "DROP CONSTRAINT " + (s.if_exists ? "IF EXISTS " : "") + ident(s.target) +
                       (s.cascade ? " CASCADE" : "");
            case A::rename_constraint: return q + "RENAME CONSTRAINT " + ident(s.target) + " TO " + ident(s.new_name);
            case A::validate_constraint: return q + "VALIDATE CONSTRAINT " + ident(s.target);
            case A::rename: return q + "RENAME TO " + ident(s.new_name);
            case A::owner: return q + "OWNER TO " + (s.owner ? role(*s.owner) : std::string());
            }
            return q;
        }
        case stmt_kind::create_type:
        {
            const auto& s = static_cast<const create_type_statement&>(st);
            if (s.composite)
            {
                std::string q = "CREATE TYPE " + name(s.name) + " AS (";
                for (size_t i = 0; i < s.attributes.size(); ++i)
                    q += (i ? ", " : "") + column(s.attributes[i]);
                return q + ")";
            }
            if (s.range)
            {
                std::string q = "CREATE TYPE " + name(s.name) + " AS RANGE (SUBTYPE = " + to_sql(*s.subtype);
                const std::pair<const char*, const qname*> opts[] = {
                    {"SUBTYPE_OPCLASS", &s.subtype_opclass}, {"COLLATION", &s.collation}, {"CANONICAL", &s.canonical},
                    {"SUBTYPE_DIFF", &s.subtype_diff}, {"MULTIRANGE_TYPE_NAME", &s.multirange_name}};
                for (const auto& [k, v] : opts)
                    if (!v->parts.empty())
                        q += std::string(", ") + k + " = " + name(*v);
                return q + ")";
            }
            if (s.shell)
                return "CREATE TYPE " + name(s.name);
            if (s.base)
            {
                std::string q = "CREATE TYPE " + name(s.name) + " (";
                for (size_t i = 0; i < s.params.size(); ++i)
                {
                    const auto& p = s.params[i];
                    q += (i ? ", " : "") + label(p.name);
                    if (!p.has_value)
                        continue;
                    const bool bare = !p.text.empty() &&
                                      (p.text == "true" || p.text == "false" ||
                                       std::all_of(p.text.begin() + (p.text[0] == '-'), p.text.end(),
                                                   [](char c) { return c >= '0' && c <= '9'; }));
                    q += " = " + (!p.q.parts.empty() ? name(p.q) : bare ? p.text : literal(p.text));
                }
                return q + ")";
            }
            std::string q = "CREATE TYPE " + name(s.name) + " AS ENUM (";
            for (size_t i = 0; i < s.labels.size(); ++i)
                q += (i ? ", " : "") + literal(s.labels[i]);
            return q + ")";
        }
        case stmt_kind::alter_type:
        {
            const auto& s = static_cast<const alter_type_statement&>(st);
            using A = alter_type_statement::action;
            std::string q = "ALTER TYPE " + name(s.name) + " ";
            switch (s.act)
            {
            case A::add_value:
                q += std::string("ADD VALUE ") + (s.if_not_exists ? "IF NOT EXISTS " : "") + literal(s.value);
                if (!s.neighbor.empty())
                    q += (s.after ? " AFTER " : " BEFORE ") + literal(s.neighbor);
                return q;
            case A::rename_value: return q + "RENAME VALUE " + literal(s.value) + " TO " + literal(s.new_name);
            case A::rename: return q + "RENAME TO " + ident(s.new_name);
            case A::owner: return q + "OWNER TO " + role(*s.owner);
            case A::set_schema: return q + "SET SCHEMA " + ident(s.new_name);
            }
            return q;
        }
        case stmt_kind::close_cursor:
        {
            const auto& s = static_cast<const close_cursor_statement&>(st);
            return "CLOSE " + (s.name.empty() ? std::string("ALL") : ident(s.name));
        }
        case stmt_kind::deallocate:
        {
            const auto& s = static_cast<const deallocate_statement&>(st);
            return "DEALLOCATE " + (s.name.empty() ? std::string("ALL") : ident(s.name));
        }
        case stmt_kind::comment:
        {
            const auto& s = static_cast<const comment_statement&>(st);
            std::string o = s.object;
            for (char& c : o)
                c = static_cast<char>(c >= 'a' && c <= 'z' ? c - 32 : c);
            std::string q = "COMMENT ON " + o + " ";
            if (!s.constraint.empty())
                q += ident(s.constraint) + " ON ";
            return q + name(s.name) + " IS " + (s.null_text ? std::string("NULL") : literal(s.text));
        }
        case stmt_kind::checkpoint:
        {
            const auto& s = static_cast<const checkpoint_statement&>(st);
            return s.options.empty() ? std::string("CHECKPOINT") : "CHECKPOINT " + generic(s.options);
        }
        case stmt_kind::wait:
        {
            const auto& s = static_cast<const wait_statement&>(st);
            return "WAIT FOR LSN " + literal(s.lsn) + (s.options.empty() ? std::string() : " WITH " + generic(s.options));
        }
        case stmt_kind::lock:
        {
            const auto& s = static_cast<const lock_statement&>(st);
            std::string q = "LOCK TABLE ";
            for (size_t i = 0; i < s.tables.size(); ++i)
                q += (i ? ", " : "") + name(s.tables[i]);
            return q + " IN " + upper(s.mode) + " MODE" + (s.nowait ? " NOWAIT" : "");
        }
        case stmt_kind::discard:
        {
            std::string w = static_cast<const discard_statement&>(st).what;
            for (char& c : w)
                c = static_cast<char>(c >= 'a' && c <= 'z' ? c - 32 : c);
            return "DISCARD " + w;
        }
        case stmt_kind::listen:
        {
            const auto& s = static_cast<const listen_statement&>(st);
            return (s.unlisten ? "UNLISTEN " : "LISTEN ") + (s.channel == "*" && s.unlisten ? std::string("*") : ident(s.channel));
        }
        case stmt_kind::notify:
        {
            const auto& s = static_cast<const notify_statement&>(st);
            return "NOTIFY " + ident(s.channel) + (s.has_payload ? ", " + literal(s.payload) : std::string());
        }
        case stmt_kind::call: return "CALL " + to_sql(*static_cast<const call_statement&>(st).call);
        case stmt_kind::do_:
        {
            const auto& s = static_cast<const do_statement&>(st);
            return "DO " + (s.language.empty() ? std::string() : "LANGUAGE " + ident(s.language) + " ") + literal(s.code);
        }
        case stmt_kind::set_constraints:
        {
            const auto& s = static_cast<const set_constraints_statement&>(st);
            std::string q = "SET CONSTRAINTS ";
            if (s.names.empty())
                q += "ALL";
            for (size_t i = 0; i < s.names.size(); ++i)
                q += (i ? ", " : "") + name(s.names[i]);
            return q + (s.deferred ? " DEFERRED" : " IMMEDIATE");
        }
        case stmt_kind::grant:
        {
            const auto& s = static_cast<const grant_statement&>(st);
            std::string q = s.grant ? "GRANT " : "REVOKE ";
            if (!s.grant && s.grant_option)
                q += "GRANT OPTION FOR ";
            const auto cols = [&](size_t i) {
                std::string c;
                if (i < s.columns.size() && !s.columns[i].empty())
                {
                    c = " (";
                    for (size_t k = 0; k < s.columns[i].size(); ++k)
                        c += (k ? ", " : "") + ident(s.columns[i][k]);
                    c += ")";
                }
                return c;
            };
            if (s.privileges.empty())
                q += "ALL PRIVILEGES" + cols(0);
            for (size_t i = 0; i < s.privileges.size(); ++i)
                q += (i ? ", " : "") + upper(s.privileges[i]) + cols(i);
            using T = grant_statement::target;
            switch (s.on)
            {
            case T::table: q += " ON TABLE "; break;
            case T::sequence: q += " ON SEQUENCE "; break;
            case T::schema: q += " ON SCHEMA "; break;
            case T::database: q += " ON DATABASE "; break;
            case T::function: q += " ON FUNCTION "; break;
            case T::type: q += " ON TYPE "; break;
            case T::domain: q += " ON DOMAIN "; break;
            case T::language: q += " ON LANGUAGE "; break;
            case T::all_tables: q += " ON ALL TABLES IN SCHEMA "; break;
            case T::all_sequences: q += " ON ALL SEQUENCES IN SCHEMA "; break;
            case T::all_functions: q += " ON ALL FUNCTIONS IN SCHEMA "; break;
            }
            for (size_t i = 0; i < s.objects.size(); ++i)
                q += (i ? ", " : "") + name(s.objects[i]);
            q += (s.grant ? " TO " : " FROM ") + roles(s.grantees);
            if (s.grant && s.grant_option)
                q += " WITH GRANT OPTION";
            if (s.granted_by)
                q += " GRANTED BY " + role(*s.granted_by);
            return q + (s.cascade ? " CASCADE" : s.restrict ? " RESTRICT" : "");
        }
        case stmt_kind::grant_role:
        {
            const auto& s = static_cast<const grant_role_statement&>(st);
            std::string q = s.grant ? "GRANT " : "REVOKE ";
            if (!s.grant)
                q += s.admin_option ? "ADMIN OPTION FOR " : s.no_inherit ? "INHERIT OPTION FOR "
                                                         : s.no_set      ? "SET OPTION FOR "
                                                                         : "";
            for (size_t i = 0; i < s.roles.size(); ++i)
                q += (i ? ", " : "") + ident(s.roles[i]);
            q += (s.grant ? " TO " : " FROM ") + roles(s.grantees);
            if (s.grant)
            {
                std::string w;
                if (s.admin_option)
                    w += ", ADMIN OPTION";
                if (s.no_inherit)
                    w += ", INHERIT FALSE";
                if (s.no_set)
                    w += ", SET FALSE";
                if (!w.empty())
                    q += " WITH " + w.substr(2);
            }
            if (s.granted_by)
                q += " GRANTED BY " + role(*s.granted_by);
            return q + (s.cascade ? " CASCADE" : s.restrict ? " RESTRICT" : "");
        }
        case stmt_kind::role:
        {
            const auto& s = static_cast<const role_statement&>(st);
            using R = role_statement::type;
            if (s.t == R::drop)
                return std::string("DROP ROLE ") + (s.if_exists ? "IF EXISTS " : "") + roles(s.names);
            if (s.t == R::drop_owned)
                return "DROP OWNED BY " + roles(s.names) + (s.options.empty() ? "" : " CASCADE");
            if (s.t == R::reassign_owned)
                return "REASSIGN OWNED BY " + roles(s.names) + " TO " + role(s.to);
            std::string q = s.t == R::create ? (s.user ? "CREATE USER " : "CREATE ROLE ") : "ALTER ROLE ";
            q += role(s.names.at(0));
            if (!s.new_name.empty())
                return q + " RENAME TO " + ident(s.new_name);
            for (const option& o : s.options)
            {
                if (o.name == "in database")
                    q += " IN DATABASE " + ident(o.value);
                else if (o.name == "set")
                {
                    q += " SET " + o.value;
                    if (o.k == option::kind::star)
                        q += " FROM CURRENT";
                    else if (o.k == option::kind::none)
                        q += " TO DEFAULT";
                    else
                        for (size_t i = 0; i < o.list.size(); ++i)
                            q += (i ? ", " : " TO ") + literal(o.list[i]);
                }
                else if (o.name == "reset")
                    q += " RESET " + o.value;
                else if (o.name == "password")
                    q += o.k == option::kind::string ? " PASSWORD " + literal(o.value) : std::string(" PASSWORD NULL");
                else if (o.name == "valid until")
                    q += " VALID UNTIL " + literal(o.value);
                else if (o.name == "connection limit" || o.name == "sysid")
                    q += " " + upper(o.name) + " " + o.value;
                else if (o.k == option::kind::list)
                {
                    q += " " + upper(o.name);
                    for (size_t i = 0; i < o.list.size(); ++i)
                        q += (i ? ", " : " ") + ident(o.list[i]);
                }
                else
                    q += " " + upper(o.name);
            }
            return q;
        }
        }
        return std::string();
    }
};

}   // namespace

std::string to_sql(const type_name& t)
{
    writer w;
    std::string s = t.setof ? "SETOF " : "";
    const bool interval = t.name.parts.size() == 2 && t.name.parts[0] == "pg_catalog" && t.name.parts[1] == "interval";
    if (interval && !t.interval_fields.empty())
    {
        s += "interval " + t.interval_fields;
        if (!t.mods.empty())
            s += "(" + w.list(t.mods) + ")";
    }
    else
    {
        s += name(t.name);
        if (!t.mods.empty())
            s += "(" + w.list(t.mods) + ")";
    }
    for (int i = 0; i < t.array_dims; ++i)
        s += "[]";
    return s;
}

std::string to_sql(const statement& s)
{
    writer w;
    return w.stmt(s);
}

std::string to_sql(const expr& e)
{
    writer w;
    return w.e(e);
}

std::string to_sql(const select_stmt& s)
{
    writer w;
    return w.select(s);
}

}   // namespace socketley::sql::ast
