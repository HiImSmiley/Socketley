#include "db_ruleutils.h"

#include <cctype>

#include "db_pgcatalog.h"

namespace socketley::sql::db
{

namespace
{

using bound::kind;

bool is_operator(const bound::expr& x)
{
    return x.k == kind::call && !static_cast<const bound::call&>(x).op.empty();
}

// The functions SQL spells as keywords, which ruleutils writes as the keyword.
const char* sql_keyword(std::string_view f)
{
    static constexpr std::pair<std::string_view, const char*> words[] = {
        {"current_date", "CURRENT_DATE"},       {"current_time", "CURRENT_TIME"},
        {"current_timestamp", "CURRENT_TIMESTAMP"}, {"localtime", "LOCALTIME"},
        {"localtimestamp", "LOCALTIMESTAMP"},   {"current_user", "CURRENT_USER"},
        {"current_role", "CURRENT_ROLE"},       {"session_user", "SESSION_USER"},
        {"user", "USER"},                       {"current_catalog", "CURRENT_CATALOG"},
        {"current_schema", "CURRENT_SCHEMA"},   {"system_user", "SYSTEM_USER"}};
    for (const auto& [n, w] : words)
        if (n == f)
            return w;
    return nullptr;
}

struct printer
{
    const relation_desc& rel;
    const rule_context& cx;
    bool ok{true};

    std::string open() const { return cx.pretty ? "" : "("; }
    std::string close() const { return cx.pretty ? "" : ")"; }

    // The type a cast names: its domain (or the domain's array type) where it is one.
    type_ref domain_type(const bound::cast& c) const
    {
        if (!c.domain)
            return c.type;
        const domain_desc* d = cx.catalog ? cx.catalog->domain(c.domain->domain) : nullptr;
        return {c.domain_elements ? (d ? d->array_id : c.type.oid) : c.domain->domain, -1};
    }

    std::string type(type_ref t) const
    {
        if (cx.catalog && cx.search_path)
            return format_type(*cx.catalog, t.oid, t.typmod, *cx.search_path);
        return format_type(t.oid, t.typmod);
    }

    static std::string quote(std::string_view v)
    {
        std::string s = "'";
        for (const char ch : v)
            s += ch == '\'' ? std::string("''") : std::string(1, ch);
        return s + "'";
    }

    // The constant's text as the type's out function writes it, as ruleutils reads it from the folded Const.
    std::string value(const bound::constant& c) const
    {
        switch (c.type.oid)
        {
        case types::regclass:
        case types::regtype:
        case types::regproc:
        case types::regprocedure:
        case types::regnamespace:
        case types::regrole:
        case types::regdatabase: return cx.reg_out ? cx.reg_out(c.type.oid, c.text) : c.text;
        case types::int2:
        case types::int4:
        case types::int8:
        case types::float4:
        case types::float8:
        case types::numeric:
        case types::bool_:
        case types::date:
        case types::time:
        case types::timetz:
        case types::timestamp:
        case types::timestamptz:
        case types::interval:
        case types::uuid:
        case types::jsonb:
        {
            arena a;
            datum d{};
            db_error e;
            if (!from_text(c.type, c.text, a, d, e, cx.tz))
                return c.text;
            std::string out;
            to_text(c.type, d, out, cx.tz);
            return out;
        }
        default: return c.text;
        }
    }

    // ruleutils' get_const_expr: showtype -1 leaves the label off, 0 puts it where the literal alone would not say it.
    std::string constant(const bound::constant& c, int showtype) const
    {
        const type_oid t = c.type.oid;
        if (c.null)
            return showtype >= 0 ? "NULL::" + type(c.type) : "NULL";
        const std::string v = value(c);
        bool label = false;
        std::string s;
        switch (t)
        {
        case types::int4:
            label = v.empty() || v[0] == '-';
            s = label ? quote(v) : v;
            break;
        case types::numeric:
            // A float-looking number is read back as numeric; an integer or a NaN needs its quotes and label.
            label = v.empty() || !std::isdigit(static_cast<unsigned char>(v[0])) || v.find_first_of("eE.") == std::string::npos;
            s = label ? quote(v) : v;
            break;
        case types::bool_: s = v == "t" || v == "true" ? "true" : "false"; break;
        default: s = quote(v); break;
        }
        if (showtype < 0)
            return s;
        if (t == types::bool_ || t == types::unknown)
            label = false;
        else if (t == types::numeric)
            label = label || c.type.typmod >= 0;
        else if (t != types::int4)
            label = true;
        return label || showtype > 0 ? s + "::" + type(c.type) : s;
    }

    // ruleutils' isSimpleNode: whether `n` printed under `parent` needs no parentheses of its own in pretty mode.
    bool simple(const bound::expr& n, const bound::expr& parent) const
    {
        const auto function_like_parent = [&] {
            switch (parent.k)
            {
            case kind::cast: return false;
            case kind::call: return !is_operator(parent);
            case kind::and_:
            case kind::or_:
            case kind::not_:
            case kind::subscript:
            case kind::array:
            case kind::row:
            case kind::coalesce:
            case kind::greatest:
            case kind::least:
            case kind::grouping:
            case kind::nullif:
            case kind::aggregate:
            case kind::window:
            case kind::case_: return true;
            default: return false;
            }
        };
        switch (n.k)
        {
        case kind::column:
        case kind::constant:
        case kind::param:
        case kind::default_: return true;
        case kind::cast:
        {
            // A cast through a function reads as one; a relabel or an I/O cast is as simple as what it casts.
            const auto& c = static_cast<const bound::cast&>(n);
            if (c.how && c.how->how == cast_info::method::function)
                return true;
            return simple(*c.arg, n);
        }
        case kind::call:
        {
            const auto& c = static_cast<const bound::call&>(n);
            if (c.op.empty())
                return true;
            if (is_operator(parent))
            {
                const auto& p = static_cast<const bound::call&>(parent);
                if (c.args.size() != 2 || p.args.size() != 2)
                    return false;
                const bool lo = c.op[0] == '+' || c.op[0] == '-', hi = c.op[0] == '*' || c.op[0] == '/' || c.op[0] == '%';
                const bool plo = p.op[0] == '+' || p.op[0] == '-', phi = p.op[0] == '*' || p.op[0] == '/' || p.op[0] == '%';
                if (!(lo || hi) || !(plo || phi))
                    return false;
                if (hi && plo)
                    return true;
                if (lo && phi)
                    return false;
                // The same priority: (a - b) - c needs none, a - (b - c) does.
                return p.args[0].get() == &n;
            }
            return function_like_parent();
        }
        case kind::sublink:
        case kind::null_test:
        case kind::bool_test:
        case kind::distinct:
        case kind::in_list:
        case kind::any_all: return function_like_parent();
        case kind::and_:
        case kind::or_:
        case kind::not_:
            if (parent.k == kind::and_ || parent.k == kind::or_ || parent.k == kind::not_)
                return parent.k != kind::not_ && (n.k != kind::or_ || parent.k == kind::or_);
            return function_like_parent();
        case kind::coalesce:
        case kind::nullif:
        case kind::greatest:
        case kind::least:
        case kind::grouping:
        case kind::array:
        case kind::row:
        case kind::aggregate:
        case kind::window:
        case kind::case_:
        case kind::subscript:
        case kind::field: return true;
        }
        return false;
    }

    std::string paren(const bound::expr& n, const bound::expr& parent, bool showimplicit)
    {
        std::string s = expr(n, showimplicit);
        return cx.pretty && !simple(n, parent) ? "(" + s + ")" : s;
    }

    std::string list(const std::vector<bound::expr_ptr>& v)
    {
        std::string s;
        for (size_t i = 0; i < v.size(); ++i)
            s += (i ? ", " : "") + expr(*v[i], true);
        return s;
    }

    std::string expr(const bound::expr& n, bool showimplicit)
    {
        switch (n.k)
        {
        case kind::column:
        {
            const auto& c = static_cast<const bound::column&>(n);
            if (c.levels_up || c.rte != 0 || c.attno == 0 || c.attno > rel.columns.size())
                break;
            return cx.domain_value ? std::string("VALUE") : quote_identifier(rel.columns[c.attno - 1u].name);
        }
        case kind::constant: return constant(static_cast<const bound::constant&>(n), 0);
        case kind::param: return "$" + std::to_string(static_cast<const bound::param&>(n).number);
        case kind::call:
        {
            const auto& c = static_cast<const bound::call&>(n);
            if (!c.op.empty() && c.args.size() == 2)
                return open() + paren(*c.args[0], n, true) + " " + c.op + " " + paren(*c.args[1], n, true) + close();
            if (!c.op.empty() && c.args.size() == 1)
                return open() + c.op + " " + paren(*c.args[0], n, true) + close();
            if (!c.func || c.variadic_array)
                break;
            if (const char* w = sql_keyword(c.func->name); w && c.args.size() <= 1)
                return std::string(w) + (c.args.empty() ? "" : "(" + list(c.args) + ")");
            return quote_identifier(c.func->name) + "(" + list(c.args) + ")";
        }
        case kind::cast:
        {
            const auto& c = static_cast<const bound::cast&>(n);
            if (!c.explicit_ && !showimplicit)
                return paren(*c.arg, n, false);
            std::string a;
            if (!c.domain && c.arg->k == kind::constant && c.arg->type.oid == n.type.oid && c.arg->type.typmod < 0)
                a = constant(static_cast<const bound::constant&>(*c.arg), -1);
            else
                a = cx.pretty ? paren(*c.arg, n, false) : "(" + expr(*c.arg, false) + ")";
            return a + "::" + type(domain_type(c));
        }
        case kind::and_:
        case kind::or_:
        {
            const auto& l = static_cast<const bound::list&>(n);
            std::string s;
            for (size_t i = 0; i < l.args.size(); ++i)
                s += (i ? (n.k == kind::and_ ? " AND " : " OR ") : "") + paren(*l.args[i], n, false);
            return open() + s + close();
        }
        case kind::not_:
        {
            const auto& l = static_cast<const bound::list&>(n);
            if (l.args.size() != 1)
                break;
            return open() + "NOT " + paren(*l.args[0], n, false) + close();
        }
        case kind::null_test:
        case kind::bool_test:
        {
            const auto& t = static_cast<const bound::test&>(n);
            static const char* what[] = {"NULL", "TRUE", "FALSE", "UNKNOWN"};
            return open() + paren(*t.arg, n, true) + (t.negated ? " IS NOT " : " IS ") + what[static_cast<int>(t.w)] +
                   close();
        }
        case kind::distinct:
        {
            const auto& t = static_cast<const bound::test&>(n);
            const std::string d = open() + paren(*t.arg, n, true) + " IS DISTINCT FROM " + paren(*t.other, n, true) + close();
            // IS NOT DISTINCT FROM is NOT over the distinct test, as the parser builds it.
            return t.negated ? open() + "NOT " + d + close() : d;
        }
        case kind::in_list:
        {
            const auto& q = static_cast<const bound::quantified&>(n);
            return open() + paren(*q.left, n, true) + (q.all ? " <> ALL (ARRAY[" : " = ANY (ARRAY[") + list(q.items) +
                   "])" + close();
        }
        case kind::coalesce: return "COALESCE(" + list(static_cast<const bound::list&>(n).args) + ")";
        case kind::greatest: return "GREATEST(" + list(static_cast<const bound::list&>(n).args) + ")";
        case kind::least: return "LEAST(" + list(static_cast<const bound::list&>(n).args) + ")";
        case kind::grouping: return "GROUPING(" + list(static_cast<const bound::list&>(n).args) + ")";
        case kind::nullif: return "NULLIF(" + list(static_cast<const bound::list&>(n).args) + ")";
        case kind::array: return "ARRAY[" + list(static_cast<const bound::list&>(n).args) + "]";
        case kind::case_:
        {
            // Pretty mode lays a CASE out over lines; that one keeps its stored text.
            if (cx.pretty)
                break;
            const auto& c = static_cast<const bound::case_&>(n);
            std::string s = "CASE";
            for (const auto& [w, t] : c.whens)
                s += " WHEN " + expr(*w, false) + " THEN " + expr(*t, true);
            if (c.otherwise)
                s += " ELSE " + expr(*c.otherwise, true);
            return s + " END";
        }
        case kind::subscript:
        {
            const auto& s = static_cast<const bound::subscript&>(n);
            std::string out = s.base->k == kind::column ? expr(*s.base, false) : "(" + expr(*s.base, false) + ")";
            for (size_t k = 0; k < s.ranges.size(); ++k)
            {
                const auto& [lo, hi] = s.ranges[k];
                const bool slice = k < s.slices.size() && s.slices[k];
                out += "[" + (lo ? expr(*lo, false) : std::string()) + (slice ? ":" : "") +
                       (hi ? expr(*hi, false) : std::string()) + "]";
            }
            return out;
        }
        default: break;
        }
        ok = false;
        return {};
    }
};

}   // namespace

std::optional<std::string> rule_text(const bound::expr& e, const relation_desc& rel, const rule_context& cx)
{
    printer p{rel, cx};
    std::string s = p.expr(e, false);
    if (!p.ok)
        return std::nullopt;
    return s;
}

}   // namespace socketley::sql::db
