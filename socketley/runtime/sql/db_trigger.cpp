#include "db_trigger.h"

#include <cctype>

#include "db_pgcatalog.h"

namespace socketley::sql::db
{

pl_frame trigger_frame(const relation_desc& r, oid row_type, bool with_new, bool with_old, bool tg)
{
    pl_frame f;
    const size_t n = r.columns.size();
    for (int side = 0; side < 2; ++side)
    {
        const bool reach = side == 0 ? with_new : with_old;
        // A record the trigger cannot read keeps its slots, so every trigger of the table has one layout.
        const std::string rec = reach ? (side == 0 ? "new" : "old") : std::string("\x01");
        for (const column_desc& c : r.columns)
            f.slots.push_back({rec, c.dropped ? std::string() : c.name, c.type});
        if (reach)
            f.records.push_back({side == 0 ? "new" : "old", row_type, side * n, n});
    }
    if (!tg)
        return f;
    const type_ref text{types::text, -1}, name{types::name, -1};
    f.slots.push_back({"", "tg_op", text});
    f.slots.push_back({"", "tg_name", name});
    f.slots.push_back({"", "tg_when", text});
    f.slots.push_back({"", "tg_level", text});
    f.slots.push_back({"", "tg_table_name", name});
    f.slots.push_back({"", "tg_table_schema", name});
    f.slots.push_back({"", "tg_relid", {types::oid, -1}});
    f.slots.push_back({"", "tg_relname", name});
    f.slots.push_back({"", "tg_nargs", {types::int4, -1}});
    f.slots.push_back({"", "tg_argv", {types::text_array, -1}});
    f.slots.push_back({"", "found", {types::bool_, -1}});
    return f;
}

std::string trigger_argv(const std::vector<std::string>& args)
{
    if (args.empty())
        return "{}";
    std::string out = "[0:" + std::to_string(args.size() - 1) + "]={";
    for (size_t i = 0; i < args.size(); ++i)
    {
        out += i ? ",\"" : "\"";
        for (const char c : args[i])
        {
            if (c == '"' || c == '\\')
                out += '\\';
            out += c;
        }
        out += '"';
    }
    return out + "}";
}

pl_frame block_frame()
{
    pl_frame f;
    f.slots.push_back({"", "found", {types::bool_, -1}});
    return f;
}

bool declare_vars(const pl_block& b, const bind_context& cx, pl_frame& f, bind_error& err)
{
    for (const pl_var& v : b.vars)
    {
        std::string t = v.type, lower;
        for (const char c : t)
            lower += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        type_ref type;
        if (lower.ends_with("%rowtype") || lower == "record")
        {
            err = {"0A000", "PL/pgSQL record variables are not supported: \"" + v.name + "\" is declared " + t, {}, {}};
            return false;
        }
        if (lower.ends_with("%type"))
        {
            // table.column%TYPE: the column's type.
            const std::string ref = lower.substr(0, lower.size() - 5);
            const size_t dot = ref.rfind('.');
            const relation_desc* r = dot == std::string::npos || !cx.catalog
                                         ? nullptr
                                         : cx.catalog->resolve(ref.substr(0, dot), cx.search_path);
            const column_desc* c = r ? r->column(ref.substr(dot + 1)) : nullptr;
            if (!c)
            {
                if (dot == std::string::npos)
                    if (const int at = f.find("", ref); at >= 0)
                    {
                        f.slots.push_back({"", v.name, f.slots[static_cast<size_t>(at)].type});
                        continue;
                    }
                err = {"42704", "type \"" + t + "\" does not exist", {}, {}};
                return false;
            }
            type = c->type;
        }
        else
        {
            bound::expr_ptr e;
            if (!bind_expression("CAST(NULL AS " + t + ")", nullptr, cx, std::nullopt, e, err))
            {
                if (err.sqlstate == "XX000")
                    err = {"42601", "syntax error at or near \"" + t + "\"", {}, {}};
                return false;
            }
            type = e->type;
        }
        f.slots.push_back({"", v.name, type});
    }
    return true;
}

namespace
{

}   // namespace

bool transaction_end(std::string_view sql)
{
    std::string w;
    for (const char c : sql)
    {
        if (std::isspace(static_cast<unsigned char>(c)) || c == ';')
        {
            if (!w.empty())
                break;
            continue;
        }
        w += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return w == "commit" || w == "rollback";
}

namespace
{

// Why `steps` cannot run inside a change (a BEFORE ROW trigger, `fn` empty) or inside a query (function `fn`).
std::string refusal_in(const std::vector<pl_stmt>& steps, const std::string& fn)
{
    const std::string who = fn.empty() ? "a BEFORE ROW trigger's function" : "function " + fn;
    const std::string instead = fn.empty() ? "; use an AFTER trigger for it" : "; use CALL or DO for it";
    for (const pl_stmt& st : steps)
    {
        std::string why;
        switch (st.k)
        {
        case pl_stmt::kind::sql:
            // A function's COMMIT or ROLLBACK fails when it runs, 2D000 as in Postgres.
            if (!fn.empty() && transaction_end(st.text))
                break;
            return who + " runs expressions, IF, RAISE, PERFORM and SELECT ... INTO " +
                   (fn.empty() ? "in the change itself" : "in a query") + ": the statement \"" +
                   st.text.substr(0, 60) + "\" is not supported in it" + instead;
        case pl_stmt::kind::select_into:
        {
            std::string w;
            for (const char c : st.text.substr(0, 6))
                w += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (w != "select")
                return who + " cannot run \"" + st.text.substr(0, 60) + "\"" + (fn.empty() ? "" : " in a query") +
                       instead;
            break;
        }
        case pl_stmt::kind::return_:
        {
            if (!fn.empty())
                break;
            std::string w;
            for (const char c : st.text)
                if (!std::isspace(static_cast<unsigned char>(c)))
                    w += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (!w.empty() && w != "new" && w != "old" && w != "null")
                return "a BEFORE ROW trigger's function returns NEW, OLD or NULL here, not \"" + st.text + "\"";
            break;
        }
        case pl_stmt::kind::if_:
            for (const auto& [c, b] : st.branches)
                if (why = refusal_in(b, fn); !why.empty())
                    return why;
            if (why = refusal_in(st.otherwise, fn); !why.empty())
                return why;
            break;
        default: break;
        }
    }
    return {};
}

}   // namespace

std::string before_row_refusal(const pl_block& b)
{
    return refusal_in(b.body, {});
}

std::string query_function_refusal(const pl_block& b, const std::string& name)
{
    return refusal_in(b.body, name);
}

const function_desc* find_function(const catalog_view& cat, const std::vector<std::string>& search_path,
                                   const std::vector<std::string>& n, const std::vector<type_oid>* args, int& matches)
{
    matches = 0;
    if (n.empty() || n.size() > 2)
        return nullptr;
    std::vector<oid> schemas;
    if (n.size() == 2)
    {
        if (const schema_desc* s = cat.schema(n[0]))
            schemas.push_back(s->id);
    }
    else
        for (const std::string& p : search_path)
            if (const schema_desc* s = cat.schema(p))
                schemas.push_back(s->id);
    for (const oid sc : schemas)
    {
        const function_desc* found = nullptr;
        for (const function_desc& f : cat.functions())
            if (f.schema == sc && f.name == n.back())
            {
                if (args && f.signature() != *args)
                    continue;
                ++matches;
                found = &f;
            }
        if (found)
            return found;
    }
    return nullptr;
}

namespace
{

std::string type_text(const catalog_view& cat, type_ref t, const std::vector<std::string>& path)
{
    if (t.oid == trigger_type_oid)
        return "trigger";
    if (t.oid == void_type_oid)
        return "void";
    if (t.oid == types::record)
        return "record";
    return format_type(cat, t.oid, t.typmod, path);
}

std::string qualified_function(const catalog_view& cat, const function_desc& f, const std::vector<std::string>& path)
{
    // Qualified when the search path would not find it first.
    int m = 0;
    const auto sig = f.signature();
    const function_desc* first = find_function(cat, path, {f.name}, &sig, m);
    const schema_desc* s = cat.schema(f.schema);
    if (first == &f || !s)
        return quote_identifier(f.name);
    return quote_identifier(s->name) + "." + quote_identifier(f.name);
}

std::string literal(std::string_view s)
{
    std::string out = "'";
    for (const char c : s)
    {
        if (c == '\'')
            out += '\'';
        out += c;
    }
    return out + "'";
}

}   // namespace

std::string function_signature(const catalog_view& cat, const function_desc& f, const std::vector<std::string>& path)
{
    std::string out = f.name + "(";
    bool first = true;
    for (const function_desc::arg& a : f.args)
        if (a.mode == 'i' || a.mode == 'b' || a.mode == 'v')
        {
            // format_procedure: no blank after the comma.
            out += (first ? "" : ",") + type_text(cat, a.type, path);
            first = false;
        }
    return out + ")";
}

std::string function_arguments(const catalog_view& cat, const function_desc& f, const std::vector<std::string>& path,
                               bool identity)
{
    std::string out;
    for (const function_desc::arg& a : f.args)
    {
        if (a.mode == 't' || (identity && a.mode == 'o'))
            continue;
        if (!out.empty())
            out += ", ";
        if (a.mode == 'o')
            out += "OUT ";
        else if (a.mode == 'b')
            out += "INOUT ";
        else if (a.mode == 'v')
            out += "VARIADIC ";
        if (!a.name.empty())
            out += quote_identifier(a.name) + " ";
        out += type_text(cat, a.type, path);
        if (!identity && a.default_sql)
            out += " DEFAULT " + *a.default_sql;
    }
    return out;
}

std::string function_result(const catalog_view& cat, const function_desc& f, const std::vector<std::string>& path)
{
    std::string table;
    for (const function_desc::arg& a : f.args)
        if (a.mode == 't')
            table += (table.empty() ? "" : ", ") + quote_identifier(a.name) + " " + type_text(cat, a.type, path);
    if (!table.empty())
        return "TABLE(" + table + ")";
    return (f.returns_set ? "SETOF " : "") + type_text(cat, f.result, path);
}

bool sql_standard_body(const function_desc& f)
{
    if (f.language != "sql" || f.body.size() < 7)
        return false;
    std::string head = f.body.substr(0, 7);
    for (char& c : head)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return head == "return " || head == "return\n" || head == "return\t";
}

std::string function_definition(const catalog_view& cat, const function_desc& f, const std::vector<std::string>& path)
{
    const schema_desc* s = cat.schema(f.schema);
    std::string out = std::string("CREATE OR REPLACE ") + (f.procedure ? "PROCEDURE " : "FUNCTION ") +
                      (s ? quote_identifier(s->name) + "." : std::string()) + quote_identifier(f.name) + "(" +
                      function_arguments(cat, f, path, false) + ")\n";
    if (!f.procedure)
        out += " RETURNS " + function_result(cat, f, path) + "\n";
    out += " LANGUAGE " + f.language + "\n";
    if (f.volatility == 'i')
        out += " IMMUTABLE";
    else if (f.volatility == 's')
        out += " STABLE";
    if (f.parallel == 's')
        out += " PARALLEL SAFE";
    else if (f.parallel == 'r')
        out += " PARALLEL RESTRICTED";
    if (f.leakproof)
        out += " LEAKPROOF";
    if (f.strict)
        out += " STRICT";
    if (f.security_definer)
        out += " SECURITY DEFINER";
    if (f.cost != 100)
    {
        char b[32];
        std::snprintf(b, sizeof b, "%g", f.cost);
        out += std::string(" COST ") + b;
    }
    if (f.returns_set && f.rows != 1000 && f.rows > 0)
    {
        char b[32];
        std::snprintf(b, sizeof b, "%g", f.rows);
        out += std::string(" ROWS ") + b;
    }
    if (out.back() != '\n')
        out += "\n";
    for (const std::string& c : f.config)
        if (const size_t eq = c.find('='); eq != std::string::npos)
            out += " SET " + c.substr(0, eq) + " TO " + literal(c.substr(eq + 1)) + "\n";
    if (sql_standard_body(f))
        return out + f.body + "\n";
    // The body in dollar quotes whose tag it does not hold.
    std::string tag = "$function$";
    while (f.body.find(tag) != std::string::npos)
        tag.insert(tag.size() - 1, "x");
    return out + "AS " + tag + f.body + tag + "\n";
}

std::string trigger_definition(const catalog_view& cat, const relation_desc& r, const trigger_desc& t,
                               const std::vector<std::string>& path)
{
    std::string out = "CREATE TRIGGER " + quote_identifier(t.name) + " ";
    out += t.type & trigger_before ? "BEFORE" : t.type & trigger_instead ? "INSTEAD OF" : "AFTER";
    bool first = true;
    const auto event = [&](uint16_t bit, const char* w) {
        if (!(t.type & bit))
            return;
        out += first ? " " : " OR ";
        out += w;
        first = false;
        if (bit == trigger_update && !t.columns.empty())
        {
            out += " OF ";
            for (size_t i = 0; i < t.columns.size(); ++i)
            {
                std::string n;
                for (const column_desc& c : r.columns)
                    if (c.attnum == t.columns[i])
                        n = c.name;
                out += (i ? ", " : "") + quote_identifier(n);
            }
        }
    };
    event(trigger_insert, "INSERT");
    event(trigger_delete, "DELETE");
    event(trigger_update, "UPDATE");
    event(trigger_truncate, "TRUNCATE");
    const schema_desc* s = cat.schema(r.schema);
    out += " ON " + (s ? quote_identifier(s->name) + "." : std::string()) + quote_identifier(r.name);
    out += t.type & trigger_row ? " FOR EACH ROW" : " FOR EACH STATEMENT";
    if (t.when_sql)
        out += " WHEN (" + *t.when_sql + ")";
    const function_desc* f = cat.function(t.function);
    out += " EXECUTE FUNCTION " + (f ? qualified_function(cat, *f, path) : std::to_string(t.function)) + "(";
    for (size_t i = 0; i < t.args.size(); ++i)
        out += (i ? ", " : "") + literal(t.args[i]);
    return out + ")";
}

}   // namespace socketley::sql::db
