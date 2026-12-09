#include "db_pgcatalog.h"
#include "db_collation.h"
#include "db_partition.h"
#include "db_range.h"
#include "db_gin.h"
#include "db_gist.h"
#include "db_hnsw.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <set>
#include <span>
#include <tuple>

#include "db_datetime.h"
#include "db_engine.h"
#include "db_locks.h"
#include "db_trigger.h"
#include "db_types.h"
#include "../../shared/sql/pg_format.h"
#include "../../shared/sql/sql_parse.h"

namespace socketley::sql::db
{

namespace
{

using cell = std::optional<std::string>;

cell t(std::string s) { return cell(std::move(s)); }
cell n(int64_t v) { return cell(std::to_string(v)); }
cell b(bool v) { return cell(v ? "t" : "f"); }
cell ch(char c) { return c ? cell(std::string(1, c)) : cell(std::string()); }
const cell null{};

template <class T>
cell array(const std::vector<T>& v)
{
    std::string s = "{";
    for (size_t i = 0; i < v.size(); ++i)
        s += (i ? "," : "") + std::to_string(v[i]);
    return t(s + "}");
}

const type_info* info(type_oid o) { return type_of(o); }

int16_t type_len(type_oid o)
{
    const type_info* i = info(o);
    return i ? i->length : -1;
}

char type_align(type_oid o)
{
    // An array is aligned as its elements, at least to an int (_int8 'd', _int2 'i'); a range as its subtype.
    if (const type_info* i = info(o); i && i->cat == category::array && i->element)
        return type_align(i->element) == 'd' ? 'd' : 'i';
    if (const range_shape* r = range_of(o))
        return type_align(r->subtype) == 'd' ? 'd' : 'i';
    const int16_t l = type_len(o);
    return l == 1 ? 'c' : l == 2 ? 's' : l == 8 || o == types::point || o == types::box ? 'd' : 'i';
}

// typstorage: fixed length plain, numeric and the network types main (kept inline, compressed), the rest extended.
const char* type_storage(type_oid o)
{
    if (o == types::numeric || o == types::inet || o == types::cidr)
        return "m";
    return type_len(o) > 0 ? "p" : "x";
}

bool texty(type_oid o)
{
    return o == types::text || o == types::varchar || o == types::bpchar || o == types::name;
}

std::string type_name(type_oid o)
{
    const type_info* i = info(o);
    return i ? std::string(i->name) : std::to_string(o);
}

// information_schema's data_type: the SQL standard's name of the type.
std::string sql_type_name(type_ref ty)
{
    switch (ty.oid)
    {
    case types::int2: return "smallint";
    case types::int4: return "integer";
    case types::int8: return "bigint";
    case types::float4: return "real";
    case types::float8: return "double precision";
    case types::numeric: return "numeric";
    case types::bool_: return "boolean";
    case types::char_: return "\"char\"";
    case types::text: return "text";
    case types::varchar: return "character varying";
    case types::bpchar: return "character";
    case types::bytea: return "bytea";
    case types::date: return "date";
    case types::time: return "time without time zone";
    case types::timetz: return "time with time zone";
    case types::timestamp: return "timestamp without time zone";
    case types::timestamptz: return "timestamp with time zone";
    case types::interval: return "interval";
    case types::json: return "json";
    case types::jsonb: return "jsonb";
    case types::uuid: return "uuid";
    case types::oid: return "oid";
    case types::name: return "name";
    case types::bit: return "bit";
    case types::varbit: return "bit varying";
    default: break;
    }
    const type_info* i = info(ty.oid);
    if (i && i->element)
        return "ARRAY";
    return enum_labels(ty.oid) ? "USER-DEFINED" : type_name(ty.oid);
}

const char* relkind(const relation_desc& r)
{
    switch (r.k)
    {
    case relation_desc::kind::table: return "r";
    case relation_desc::kind::view: return "v";
    case relation_desc::kind::materialized_view: return "m";
    case relation_desc::kind::sequence: return "S";
    case relation_desc::kind::composite: return "c";
    case relation_desc::kind::partitioned: return "p";
    case relation_desc::kind::system: return r.schema == information_schema_namespace || r.id >= 12000 ? "v" : "r";
    }
    return "r";
}


char fk_char(fk_action a)
{
    switch (a)
    {
    case fk_action::no_action: return 'a';
    case fk_action::restrict: return 'r';
    case fk_action::cascade: return 'c';
    case fk_action::set_null: return 'n';
    case fk_action::set_default: return 'd';
    }
    return 'a';
}

std::string schema_name(const catalog_view& cat, oid s)
{
    if (const schema_desc* d = cat.schema(s))
        return d->name;
    return s == pg_catalog_namespace ? "pg_catalog" : s == information_schema_namespace ? "information_schema" : "";
}

// Every relation a catalog row describes: the database's own, then the system ones.
std::vector<std::shared_ptr<const relation_desc>> all_relations(const catalog_view& cat)
{
    std::vector<std::shared_ptr<const relation_desc>> out(cat.relations().begin(), cat.relations().end());
    for (oid id = 1; id < 14000; ++id)
        if (auto s = system_relation(id))
            out.push_back(std::move(s));
    return out;
}

std::string quote_ident(const std::string& s)
{
    return quote_identifier(s);
}

// An array's text form as array_out writes it: an element quoted only where it has to be.
std::string array_text(const std::vector<std::string>& v)
{
    std::string s = "{";
    for (size_t i = 0; i < v.size(); ++i)
    {
        if (i)
            s += ',';
        const std::string& e = v[i];
        bool quote = e.empty() || (e.size() == 4 && (e[0] | 0x20) == 'n' && (e[1] | 0x20) == 'u' &&
                                   (e[2] | 0x20) == 'l' && (e[3] | 0x20) == 'l');
        for (const char c : e)
            quote = quote || c == '{' || c == '}' || c == ',' || c == '"' || c == '\\' ||
                    std::isspace(static_cast<unsigned char>(c));
        if (!quote)
        {
            s += e;
            continue;
        }
        s += '"';
        for (const char c : e)
        {
            if (c == '"' || c == '\\')
                s += '\\';
            s += c;
        }
        s += '"';
    }
    return s + "}";
}

// A text[]'s text form.
std::string text_array(const std::vector<std::string>& v)
{
    std::string s = "{";
    for (size_t i = 0; i < v.size(); ++i)
    {
        if (i)
            s += ',';
        s += '"';
        for (const char c : v[i])
        {
            if (c == '"' || c == '\\')
                s += '\\';
            s += c;
        }
        s += '"';
    }
    return s + "}";
}

struct setting_meta
{
    std::string_view key, name, unit, category, short_desc, context, vartype, min_val, max_val, enumvals, boot_val;
    bool boot_null() const { return boot_val == "\x01"; }
};

constexpr setting_meta settings_meta[] = {
#include "db_settings_meta.inc"
};

const setting_meta* setting_meta_of(std::string_view key)
{
    const auto it = std::lower_bound(std::begin(settings_meta), std::end(settings_meta), key,
                                     [](const setting_meta& m, std::string_view k) { return m.key < k; });
    return it != std::end(settings_meta) && it->key == key ? it : nullptr;
}

// A setting's value in its pg_settings unit ("7d" in s is 604800, "4MB" in kB is 4096); the text itself without one.
std::string in_setting_unit(std::string_view v, std::string_view unit)
{
    if (unit.empty())
        return std::string(v);
    std::string s(v);
    char* end = nullptr;
    const double n = std::strtod(s.c_str(), &end);
    if (end == s.c_str())
        return s;
    std::string suffix(end);
    std::erase(suffix, ' ');
    const bool time = unit == "ms" || unit == "s";
    static constexpr std::pair<std::string_view, double> times[] = {{"us", 0.001}, {"ms", 1}, {"s", 1000}, {"min", 60000},
                                                                      {"h", 3600000}, {"d", 86400000}};
    static constexpr std::pair<std::string_view, double> sizes[] = {{"B", 1}, {"kB", 1024}, {"MB", 1048576},
                                                                      {"GB", 1073741824.0}, {"TB", 1099511627776.0}};
    const auto factor = [&](std::string_view u) {
        using units = std::span<const std::pair<std::string_view, double>>;
        for (const auto& [name, f] : time ? units(times) : units(sizes))
            if (name == u)
                return f;
        return 0.0;
    };
    const double from = suffix.empty() ? factor(unit) : factor(suffix), to = factor(unit);
    if (from == 0 || to == 0)
        return s;
    return std::to_string(std::llround(n * from / to));
}

// A role as pg_roles shows it: the bootstrap superuser, --users' accounts, the catalog's roles, and any other name
// that owns something (an account since removed, a session of --anonymous).
constexpr oid pg_database_owner_oid = 6171;

struct role_row
{
    std::string name;
    oid id{0};
    bool super{false}, inherit{true}, createrole{false}, createdb{false}, login{false}, replication{false},
        bypassrls{false};
    int64_t conn{-1};
    std::optional<std::string> valid_until;
    std::vector<std::string> config;
    std::string password;
};

std::vector<role_row> all_roles(const catalog_view& cat, const system_context& cx)
{
    std::vector<role_row> out;
    std::set<std::string> seen;
    const auto add = [&](role_row r) {
        if (!r.name.empty() && seen.insert(r.name).second)
            out.push_back(std::move(r));
    };
    role_row boot;
    boot.name = std::string(bootstrap_role);
    boot.id = 10;
    boot.super = boot.createrole = boot.createdb = boot.replication = boot.bypassrls = true;
    add(boot);
    // Postgres' predefined owner of the public schema, whose members are each database's owner.
    role_row dbo;
    dbo.name = "pg_database_owner";
    dbo.id = pg_database_owner_oid;
    add(dbo);
    for (const role_desc& d : role_catalog(cat, cx.global.get()).roles())
    {
        role_row r;
        r.name = d.name;
        r.id = d.id;
        r.super = d.superuser;
        r.inherit = d.inherit;
        r.createrole = d.createrole;
        r.createdb = d.createdb;
        r.login = d.login;
        r.replication = d.replication;
        r.bypassrls = d.bypassrls;
        r.conn = d.connection_limit;
        r.valid_until = d.valid_until;
        r.config = d.config;
        r.password = d.password;
        add(std::move(r));
    }
    if (cx.accounts)
        for (const account_role& a : *cx.accounts)
        {
            role_row r;
            r.name = a.name;
            r.id = role_oid(role_catalog(cat, cx.global.get()), a.name);
            r.login = true;
            r.super = r.createrole = r.createdb = r.bypassrls = a.admin;
            add(std::move(r));
        }
    std::vector<std::string> others{cx.user, cx.session_user};
    for (const auto& r : cat.relations())
        others.push_back(r->owner);
    for (const schema_desc& s : cat.schemas())
        others.push_back(s.owner);
    for (const std::string& o : others)
    {
        role_row r;
        r.name = o;
        r.id = role_oid(role_catalog(cat, cx.global.get()), o);
        r.login = true;
        r.super = (o == cx.user && cx.superuser);
        r.createrole = r.createdb = r.bypassrls = r.super;
        add(std::move(r));
    }
    std::sort(out.begin(), out.end(), [](const role_row& a, const role_row& b) { return a.id < b.id; });
    return out;
}

// Whether ruleutils' text of an index expression is a bare call (looks_like_function), which goes unwrapped.
bool bare_call(const std::string& s)
{
    size_t i = 0;
    while (i < s.size() && (std::isalnum(static_cast<unsigned char>(s[i])) || s[i] == '_' || s[i] == '.' || s[i] == '"'))
        ++i;
    if (i == 0 || i >= s.size() || s[i] != '(')
        return false;
    int depth = 0;
    bool quoted = false;
    for (size_t j = i; j < s.size(); ++j)
    {
        if (s[j] == '\'')
            quoted = !quoted;
        else if (!quoted && s[j] == '(')
            ++depth;
        else if (!quoted && s[j] == ')' && --depth == 0)
            return j == s.size() - 1;
    }
    return false;
}

// An index expression or predicate as ruleutils prints it, the stored text where it cannot.
std::string index_expr(const system_context& cx, const std::shared_ptr<const relation_desc>& r, const std::string& sql,
                       bool pretty, bool predicate)
{
    const std::optional<std::string> t = cx.rule ? cx.rule(r, sql, pretty, false) : std::nullopt;
    if (!t)
        return predicate ? sql : index_expression_text(sql);
    return predicate || bare_call(*t) ? *t : "(" + *t + ")";
}

// An index's INCLUDE list and its reloptions as flatten_reloptions writes them: each name=value, the value quoted
// unless it reads as an identifier.
std::string index_tail(const relation_desc& r, const index_desc& x)
{
    std::string s;
    if (!x.include.empty())
    {
        s += " INCLUDE (";
        for (size_t i = 0; i < x.include.size(); ++i)
            s += (i ? ", " : "") + quote_ident(r.columns[static_cast<size_t>(x.include[i] - 1)].name);
        s += ")";
    }
    if (x.nulls_not_distinct)
        s += " NULLS NOT DISTINCT";
    for (size_t i = 0; i < x.options.size(); ++i)
    {
        const size_t eq = x.options[i].find('=');
        const std::string v = eq == std::string::npos ? std::string() : x.options[i].substr(eq + 1);
        s += (i ? ", " : " WITH (") + x.options[i].substr(0, eq) + "=";
        if (!v.empty() && quote_ident(v) == v)
            s += v;
        else
        {
            s += "'";
            for (const char c : v)
                s += c == '\'' ? std::string("''") : std::string(1, c);
            s += "'";
        }
    }
    if (!x.options.empty())
        s += ")";
    return s;
}

std::string index_def(const catalog_view& cat, const system_context& cx, const std::shared_ptr<const relation_desc>& rp,
                      const index_desc& x, bool pretty)
{
    const relation_desc& r = *rp;
    // An index of a partitioned table is its own alone (ON ONLY), as ruleutils prints it.
    std::string s = std::string("CREATE ") + (x.unique ? "UNIQUE " : "") + "INDEX " + quote_ident(x.name) + " ON " +
                    (r.k == relation_desc::kind::partitioned ? "ONLY " : "") + quote_ident(schema_name(cat, r.schema)) + "." + quote_ident(r.name) + " USING " +
                    (!x.am.empty() ? x.am : x.method.empty() ? "btree" : x.method) + " (";
    for (size_t i = 0; i < x.columns.size(); ++i)
    {
        s += i ? ", " : "";
        if (x.columns[i] > 0)
            s += quote_ident(r.columns[static_cast<size_t>(x.columns[i] - 1)].name);
        else
            s += i < x.exprs.size() ? index_expr(cx, rp, x.exprs[i], pretty, false) : "?";
        if (i < x.collation.size() && !x.collation[i].empty())
            s += " COLLATE " + quote_ident(x.collation[i]);
        if (i < x.opclass.size() && !x.opclass[i].empty())
            s += " " + x.opclass[i];
        const bool desc = i < x.desc.size() && x.desc[i];
        const bool nulls_first = i < x.nulls_first.size() ? x.nulls_first[i] : desc;
        if (desc)
            s += " DESC";
        if (nulls_first != desc)
            s += nulls_first ? " NULLS FIRST" : " NULLS LAST";
    }
    s += ")" + index_tail(r, x);
    if (x.where_sql)
        s += " WHERE " + index_expr(cx, rp, *x.where_sql, pretty, true);
    return s;
}

}   // namespace


std::string format_type(type_oid ty, int32_t tm)
{
    const type_info* i = info(ty);
    if (i && i->element && ty != types::int2vector && ty != types::oidvector)
        return format_type(i->element, tm) + "[]";
    const auto with = [&](const char* base, bool chars) {
        if (tm < 0)
            return std::string(base);
        return std::string(base) + "(" + std::to_string(chars ? tm - 4 : tm) + ")";
    };
    switch (ty)
    {
    case types::int2: return "smallint";
    case types::int4: return "integer";
    case types::int8: return "bigint";
    case types::float4: return "real";
    case types::float8: return "double precision";
    case types::bool_: return "boolean";
    case types::char_: return tm < 0 ? "\"char\"" : "\"char\"(" + std::to_string(tm) + ")";
    case types::varchar: return with("character varying", true);
    case types::bpchar: return tm < 0 ? "bpchar" : with("character", true);
    case types::numeric:
        if (tm < 4)
            return "numeric";
        // The scale in eleven bits with its sign, as make_numeric_typmod packs it (numeric(3,-6)).
        return "numeric(" + std::to_string(((tm - 4) >> 16) & 0xffff) + "," +
               std::to_string((((tm - 4) & 0x7ff) ^ 1024) - 1024) + ")";
    case types::timestamp: return tm < 0 ? "timestamp without time zone" : "timestamp(" + std::to_string(tm) + ") without time zone";
    case types::timestamptz: return tm < 0 ? "timestamp with time zone" : "timestamp(" + std::to_string(tm) + ") with time zone";
    case types::time: return tm < 0 ? "time without time zone" : "time(" + std::to_string(tm) + ") without time zone";
    case types::timetz: return tm < 0 ? "time with time zone" : "time(" + std::to_string(tm) + ") with time zone";
    case types::bit: return tm < 0 ? "bit" : "bit(" + std::to_string(tm) + ")";
    case types::varbit: return tm < 0 ? "bit varying" : "bit varying(" + std::to_string(tm) + ")";
    case types::vector: return tm < 0 ? "vector" : "vector(" + std::to_string(tm) + ")";
    case types::halfvec: return tm < 0 ? "halfvec" : "halfvec(" + std::to_string(tm) + ")";
    case types::sparsevec: return tm < 0 ? "sparsevec" : "sparsevec(" + std::to_string(tm) + ")";
    case types::interval: return "interval" + dt::interval_typmod_text(tm);
    default: break;
    }
    return type_name(ty);
}

std::string format_type(const catalog_view& cat, type_oid ty, int32_t tm, const std::vector<std::string>& path)
{
    for (const enum_desc& en : cat.enums())
        if (en.id == ty || en.array_id == ty)
        {
            bool visible = false;
            for (const std::string& p : path)
                if (const schema_desc* s = cat.schema(p); s && cat.enum_type(s->id, en.name))
                {
                    visible = s->id == en.schema;
                    break;
                }
            const schema_desc* sc = visible ? nullptr : cat.schema(en.schema);
            return (sc ? quote_ident(sc->name) + "." : std::string()) + quote_ident(en.name) + (en.id == ty ? "" : "[]");
        }
    for (const domain_desc& d : cat.domains())
        if (d.id == ty || d.array_id == ty)
        {
            bool visible = false;
            for (const std::string& p : path)
                if (const schema_desc* s = cat.schema(p); s && cat.domain(s->id, d.name))
                {
                    visible = s->id == d.schema;
                    break;
                }
            const schema_desc* sc = visible ? nullptr : cat.schema(d.schema);
            return (sc ? quote_ident(sc->name) + "." : std::string()) + quote_ident(d.name) + (d.id == ty ? "" : "[]");
        }
    // A relation's row type or its array, qualified where the search path does not find it by its name.
    if (const relation_desc* r = cat.by_row_type(ty))
        {
            bool visible = false;
            for (const std::string& p : path)
                if (const schema_desc* s = cat.schema(p); s && cat.relation(s->id, r->name))
                {
                    visible = s->id == r->schema;
                    break;
                }
            const schema_desc* sc = visible ? nullptr : cat.schema(r->schema);
            return (sc ? quote_ident(sc->name) + "." : std::string()) + quote_ident(r->name) +
                   (ty == row_type_of(*r) ? "" : "[]");
        }
    return format_type(ty, tm);
}

namespace
{

// A user type (an enum, a domain or an array of one): its name, schema, and whether its bare name finds it, which
// it does when its schema is the first on the search path to hold that name.  A built-in type has no name here.
struct user_type_name
{
    std::string name;
    oid schema{pg_catalog_namespace};
    bool array{false};
    bool visible{true};
};

user_type_name user_type(const catalog_view& cat, const system_context& cx, oid id)
{
    user_type_name u;
    for (const enum_desc& e : cat.enums())
        if (e.id == id || e.array_id == id)
            u = {e.name, e.schema, e.array_id == id, true};
    for (const domain_desc& d : cat.domains())
        if (d.id == id || d.array_id == id)
            u = {d.name, d.schema, d.array_id == id, true};
    if (u.name.empty())
        return u;
    const auto has = [&](oid sid) {
        for (const enum_desc& e : cat.enums())
            if (e.schema == sid && e.name == u.name)
                return true;
        for (const domain_desc& d : cat.domains())
            if (d.schema == sid && d.name == u.name)
                return true;
        return false;
    };
    u.visible = false;
    for (const std::string& p : cx.search_path)
        if (const schema_desc* sc = cat.schema(p))
        {
            if (sc->id == u.schema)
                u.visible = true;
            if (sc->id == u.schema || has(sc->id))
                break;
        }
    return u;
}

// reloptions' text of an index's WITH options: {fillfactor=50,deduplicate_items=off}.
std::string options_text(const std::vector<std::string>& options)
{
    std::string s = "{";
    for (size_t i = 0; i < options.size(); ++i)
        s += (i ? "," : "") + options[i];
    return s + "}";
}

// The extension a built-in type belongs to (citext's, pgvector's), null for one of the core.
const char* extension_of_type(type_oid o)
{
    if (o == types::citext || o == types::citext_array)
        return "citext";
    if (o == types::vector || o == types::vector_array || o == types::halfvec || o == types::halfvec_array ||
        o == types::sparsevec || o == types::sparsevec_array)
        return "vector";
    return nullptr;
}

// A type of an extension CREATE EXTENSION did not run for: no row of pg_type, nor of pg_cast, pg_operator or pg_proc.
bool absent_type(const catalog_view& cat, type_oid t)
{
    const char* ext = extension_of_type(t);
    return ext && !cat.extension(ext);
}

// Whether `r`'s bare name finds it: the session's temporary schema, then the search path, the first to hold the name.
bool relation_visible(const catalog_view& cat, const system_context& cx, const relation_desc& r)
{
    if (r.schema == pg_catalog_namespace)
        return true;
    std::vector<std::string> path;
    if (!cx.temp_schema.empty() && std::find(cx.search_path.begin(), cx.search_path.end(), cx.temp_schema) ==
                                       cx.search_path.end())
        path.push_back(cx.temp_schema);
    path.insert(path.end(), cx.search_path.begin(), cx.search_path.end());
    for (const std::string& p : path)
        if (const schema_desc* sc = cat.schema(p); sc && (sc->id == r.schema || cat.relation(sc->id, r.name)))
            return sc->id == r.schema;
    return false;
}

std::string constraint_def(const catalog_view& cat, const relation_desc& r, const constraint_desc& c,
                           const std::vector<std::string>& path)
{
    const auto cols = [&](const relation_desc& rel, const std::vector<int16_t>& at) {
        std::string s = "(";
        for (size_t i = 0; i < at.size(); ++i)
            s += (i ? ", " : "") + quote_ident(rel.columns[static_cast<size_t>(at[i] - 1)].name);
        return s + ")";
    };
    std::string s;
    switch (c.k)
    {
    case constraint_desc::kind::primary: s = "PRIMARY KEY " + cols(r, c.columns); break;
    case constraint_desc::kind::unique: s = "UNIQUE " + cols(r, c.columns); break;
    case constraint_desc::kind::exclusion:
    {
        // pg_get_constraintdef_worker: the index's method, each part WITH its operator, then its predicate.
        const index_desc* x = nullptr;
        for (const index_desc& i : r.indexes)
            if (i.id == c.index)
                x = &i;
        s = "EXCLUDE USING " + (x ? (x->am.empty() ? x->method : x->am) : std::string("gist")) + " (";
        for (size_t i = 0; x && i < x->columns.size(); ++i)
        {
            s += i ? ", " : "";
            s += x->columns[i] ? quote_ident(r.columns[static_cast<size_t>(x->columns[i] - 1)].name)
                               : index_expression_text(i < x->exprs.size() ? x->exprs[i] : std::string());
            if (i < x->collation.size() && !x->collation[i].empty())
                s += " COLLATE " + quote_ident(x->collation[i]);
            if (i < x->opclass.size() && !x->opclass[i].empty())
                s += " " + x->opclass[i];
            const bool desc = i < x->desc.size() && x->desc[i];
            const bool nulls_first = i < x->nulls_first.size() ? x->nulls_first[i] : desc;
            s += std::string(desc ? " DESC" : "") + (nulls_first == desc ? "" : nulls_first ? " NULLS FIRST" : " NULLS LAST");
            s += " WITH " + (i < c.exclude_names.size() ? c.exclude_names[i] : std::string("="));
        }
        s += ")";
        if (x)
            s += index_tail(r, *x);
        if (x && x->where_sql)
            s += " WHERE (" + *x->where_sql + ")";
        break;
    }
    case constraint_desc::kind::check: s = "CHECK (" + c.check_sql.value_or("") + ")"; break;
    case constraint_desc::kind::not_null:
        s = "NOT NULL " + (c.columns.empty() ? std::string() : quote_ident(r.columns[static_cast<size_t>(c.columns[0] - 1)].name));
        break;
    case constraint_desc::kind::foreign:
    {
        const relation_desc* ref = cat.relation(c.ref_relation);
        // The referenced table qualified by its schema when the search path would not find it, as ruleutils does.
        const relation_desc* seen = ref ? cat.resolve(ref->name, path) : nullptr;
        const std::string qual = ref && seen != ref ? quote_ident(schema_name(cat, ref->schema)) + "." : std::string();
        s = "FOREIGN KEY " + cols(r, c.columns) + " REFERENCES " +
            (ref ? qual + quote_ident(ref->name) + cols(*ref, c.ref_columns) : std::string("?"));
        if (c.match_full)
            s += " MATCH FULL";
        const auto act = [](fk_action a) {
            return a == fk_action::cascade     ? "CASCADE"
                   : a == fk_action::restrict  ? "RESTRICT"
                   : a == fk_action::set_null  ? "SET NULL"
                   : a == fk_action::set_default ? "SET DEFAULT"
                                                 : "";
        };
        if (c.on_update != fk_action::no_action)
            s += std::string(" ON UPDATE ") + act(c.on_update);
        if (c.on_delete != fk_action::no_action)
            s += std::string(" ON DELETE ") + act(c.on_delete);
        if (!c.set_columns.empty())
            s += " " + cols(r, c.set_columns);
        break;
    }
    }
    if (c.deferrable)
        s += c.initially_deferred ? " DEFERRABLE INITIALLY DEFERRED" : " DEFERRABLE";
    if (!c.enforced)
        s += " NOT ENFORCED";
    else if (!c.validated)
        s += " NOT VALID";
    return s;
}

}   // namespace

// A name as text, maybe qualified and quoted, into its parts: unquoted ones folded to lower case.
std::vector<std::string> name_parts(std::string_view text)
{
    std::vector<std::string> out(1);
    bool quoted = false;
    for (size_t i = 0; i < text.size(); ++i)
    {
        const char c = text[i];
        if (quoted)
        {
            if (c == '"' && i + 1 < text.size() && text[i + 1] == '"')
                out.back() += '"', ++i;
            else if (c == '"')
                quoted = false;
            else
                out.back() += c;
        }
        else if (c == '"')
            quoted = true;
        else if (c == '.')
            out.emplace_back();
        else
            out.back() += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

namespace
{

// A column's pg_attrdef text: its generation expression or its DEFAULT; an identity's sequence is no default there.
// Views and materialized views hold a _RETURN rule (pg_rewrite); its OID is apart from every attrdef's (id * 1000 + attnum).
bool has_rule(const relation_desc& r)
{
    return r.k == relation_desc::kind::view || r.k == relation_desc::kind::materialized_view;
}

int64_t rule_oid(const relation_desc& r) { return static_cast<int64_t>(r.id) * 1000; }

const std::string* attrdef_text(const column_desc& c)
{
    if (c.dropped || c.ident != column_desc::identity::none)
        return nullptr;
    return c.generated_sql ? &*c.generated_sql : c.default_sql ? &*c.default_sql : nullptr;
}

// public's ACL as pg_database_owner's, who owns it while the bootstrap role does here.
std::string public_acl(std::vector<privilege_desc> items)
{
    for (privilege_desc& p : items)
    {
        if (p.grantee == bootstrap_role)
            p.grantee = "pg_database_owner";
        if (p.grantor == bootstrap_role)
            p.grantor = "pg_database_owner";
    }
    return acl_items_text(items);
}

// The sequence a DEFAULT's nextval('...') names, looked up from the table's schema first as when it was written.
const relation_desc* nextval_target(const catalog_view& cat, const relation_desc& r, const std::string& sql,
                                    const std::vector<std::string>& path)
{
    const size_t at = sql.find("nextval('");
    if (at == std::string::npos)
        return nullptr;
    std::string lit;
    for (size_t i = at + 9; i < sql.size(); ++i)
    {
        if (sql[i] != '\'')
            lit += sql[i];
        else if (i + 1 < sql.size() && sql[i + 1] == '\'')
            lit += sql[++i];
        else
            break;
    }
    const std::vector<std::string> parts = name_parts(lit);
    const relation_desc* seq = nullptr;
    if (parts.size() == 2)
        seq = cat.schema(parts[0]) ? cat.relation(cat.schema(parts[0])->id, parts[1]) : nullptr;
    else if (parts.size() == 1)
    {
        std::vector<std::string> from{schema_name(cat, r.schema)};
        from.insert(from.end(), path.begin(), path.end());
        seq = cat.resolve(parts[0], from);
    }
    return seq && seq->sequence ? seq : nullptr;
}

// has_*_privilege and pg_has_role: `kinds` names each argument's type (t text, n name, o oid, 2 int2).
bool privilege_call(std::string_view fn, std::string_view kinds, std::span<const std::optional<std::string>> args,
                    const catalog_view& cat, const system_context& cx, std::optional<std::string>& out, db_error& err)
{
    const auto arg = [&](size_t i) -> std::string { return i < args.size() && args[i] ? *args[i] : std::string(); };
    const bool column = fn == "has_column_privilege";
    const bool with_user = kinds.size() == (column ? 4u : 3u);
    size_t at = 0;
    // Who is asked about: the current role, or the role the first argument names.
    const catalog_view& rc = role_catalog(cat, cx.global.get());
    principal p = cx.who;
    if (p.roles.empty())
    {
        p = principal_of(rc, cx.user, cx.superuser, cx.accounts.get(), cx.groups.get());
        add_database_owner(p, rc, cx.database);
    }
    if (with_user)
    {
        std::string user = arg(0);
        if (kinds[0] == 'o')
        {
            const oid id = static_cast<oid>(std::strtoul(user.c_str(), nullptr, 10));
            user.clear();
            for (const role_row& r : all_roles(cat, cx))
                if (r.id == id)
                    user = r.name;
            if (user.empty())
                return out = "f", true;
        }
        else if (!rc.role(user) && user != bootstrap_role && user != "public")
        {
            bool known = false;
            for (const role_row& r : all_roles(cat, cx))
                known = known || r.name == user;
            if (!known)
            {
                err = db_error{"42704", "role \"" + user + "\" does not exist"};
                return false;
            }
        }
        p = principal_of(rc, user, user == cx.user && cx.superuser, cx.accounts.get(),
                         user == cx.user ? cx.groups.get() : nullptr);
        add_database_owner(p, rc, cx.database);
        at = 1;
    }
    const size_t obj = at, priv = column ? at + 2 : at + 1;
    // The privileges asked for: a comma list, each maybe WITH GRANT OPTION; true when any is held.
    std::vector<std::pair<uint32_t, bool>> asked;
    {
        std::string list = arg(priv);
        for (char& c : list)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        size_t start = 0;
        while (start <= list.size())
        {
            size_t comma = list.find(',', start);
            if (comma == std::string::npos)
                comma = list.size();
            std::string one = list.substr(start, comma - start);
            const auto trim = [](std::string& x) {
                while (!x.empty() && std::isspace(static_cast<unsigned char>(x.back())))
                    x.pop_back();
                while (!x.empty() && std::isspace(static_cast<unsigned char>(x.front())))
                    x.erase(0, 1);
            };
            trim(one);
            bool option = false;
            if (const size_t w = one.find(" with grant option"); w != std::string::npos)
            {
                option = true;
                one.resize(w);
                trim(one);
            }
            const uint32_t bit = fn == "pg_has_role" ? (one == "member" ? 1u : one == "usage" ? 2u : one == "set" ? 4u : 0u)
                                                     : acl::bit(one);
            if (!bit)
            {
                // The name as it was written, before folding.
                std::string as_written = arg(priv).substr(start, comma - start);
                while (!as_written.empty() && std::isspace(static_cast<unsigned char>(as_written.front())))
                    as_written.erase(0, 1);
                while (!as_written.empty() && std::isspace(static_cast<unsigned char>(as_written.back())))
                    as_written.pop_back();
                err = db_error{"22023", "unrecognized privilege type: \"" + as_written + "\""};
                return false;
            }
            asked.emplace_back(bit, option);
            start = comma + 1;
        }
    }
    uint32_t have = 0, options = 0;
    if (fn == "pg_has_role")
    {
        std::string role = arg(obj);
        if (kinds[obj] == 'o')
        {
            const oid id = static_cast<oid>(std::strtoul(role.c_str(), nullptr, 10));
            for (const role_row& r : all_roles(cat, cx))
                if (r.id == id)
                    role = r.name;
        }
        if (p.superuser || member_of(rc, p.user, role, false, p.user == cx.user ? cx.groups.get() : nullptr))
            have |= 1u | 4u;
        if (p.superuser || p.has(role))
            have |= 2u;
        options = admin_of(rc, p.user, role) || p.superuser ? 7u : 0u;
    }
    else
    {
        const bool by_oid = kinds[obj] == 'o';
        const std::string text = arg(obj);
        const oid id = by_oid ? static_cast<oid>(std::strtoul(text.c_str(), nullptr, 10)) : 0;
        std::string owner;
        oid object = 0;
        acl::object k = acl::object::table;
        if (fn == "has_schema_privilege")
        {
            const std::vector<std::string> parts = name_parts(text);
            const schema_desc* sc = by_oid ? cat.schema(id) : cat.schema(parts.back());
            if (!sc)
            {
                if (by_oid)
                    return true;
                err = db_error{"3F000", "schema \"" + text + "\" does not exist"};
                return false;
            }
            object = sc->id;
            owner = sc->owner;
            k = acl::object::schema;
        }
        else if (fn == "has_database_privilege")
        {
            k = acl::object::database;
            if (cx.global)
            {
                const database_desc* d = nullptr;
                for (const database_desc& x : cx.global->databases())
                    if (!x.part_of && (by_oid ? x.id == id : x.name == text))
                        d = &x;
                if (!d && by_oid)
                    return true;
                if (!d)
                {
                    err = db_error{"3D000", "database \"" + text + "\" does not exist"};
                    return false;
                }
                have = rights_of(*cx.global, d->id, k, d->owner, p);
                options = grant_options_of(*cx.global, d->id, k, d->owner, p);
                object = 0;
            }
            else
            {
                // A session without the runtime's databases (a test's) has its one database, owned by the bootstrap
                // role.
                if (!by_oid && text != cx.database && !(cx.database.empty() && text == "postgres"))
                {
                    err = db_error{"3D000", "database \"" + text + "\" does not exist"};
                    return false;
                }
                object = database_acl_oid;
                owner = std::string(bootstrap_role);
            }
        }
        else if (fn == "has_function_privilege")
        {
            // Every function is built in, and PUBLIC may run each.
            have = acl::execute;
            options = p.superuser ? acl::execute : 0;
            object = 0;
        }
        else
        {
            const relation_desc* r = nullptr;
            static thread_local std::shared_ptr<const relation_desc> sys;
            if (by_oid)
            {
                r = cat.relation(id);
                if (!r)
                {
                    sys = system_relation(id);
                    r = sys.get();
                }
                if (!r)
                    return true;
            }
            else
            {
                const std::vector<std::string> parts = name_parts(text);
                if (parts.size() == 1)
                    r = cat.resolve(parts[0], cx.search_path);
                else if (const schema_desc* sc = cat.schema(parts[parts.size() - 2]))
                    r = cat.relation(sc->id, parts.back());
                if (!r)
                {
                    sys = parts.size() <= 2 ? system_relation(pg_catalog_namespace, parts.back()) : nullptr;
                    r = sys.get();
                }
                if (!r)
                {
                    err = db_error{"42P01", "relation \"" + text + "\" does not exist"};
                    return false;
                }
            }
            if (fn == "has_sequence_privilege" && r->k != relation_desc::kind::sequence)
            {
                err = db_error{"42809", "\"" + text + "\" is not a sequence"};
                return false;
            }
            if (r->k == relation_desc::kind::system)
            {
                // The system catalogs: SELECT for everyone but pg_authid, which is a superuser's.
                have = r->name == "pg_authid" && !p.superuser ? 0 : acl::select;
                options = p.superuser ? acl::all(acl::object::table) : 0;
                if (p.superuser)
                    have = acl::all(acl::object::table);
                object = 0;
            }
            else
            {
                object = r->id;
                owner = r->owner;
                k = r->k == relation_desc::kind::sequence ? acl::object::sequence : acl::object::table;
            }
        }
        if (object)
        {
            have = rights_of(cat, object, k, owner, p);
            options = grant_options_of(cat, object, k, owner, p);
        }
    }
    bool yes = false;
    for (const auto& [bit, option] : asked)
        yes = yes || ((have & bit) && (!option || (options & bit)));
    out = yes ? "t" : "f";
    return true;
}

}   // namespace

namespace
{

// Postgres 18's btree operator classes for the types the runtime has, at their OIDs.
struct opclass_row
{
    oid id;
    const char* name;
    oid family, intype;
    bool def;
};
constexpr opclass_row btree_opclasses[] = {
    {1978, "int4_ops", 1976, 23, true},           {1979, "int2_ops", 1976, 21, true},
    {1981, "oid_ops", 1989, 26, true},            {3122, "date_ops", 434, 1082, true},
    {3123, "float8_ops", 1970, 701, true},        {3124, "int8_ops", 1976, 20, true},
    {3125, "numeric_ops", 1988, 1700, true},      {3126, "text_ops", 1994, 25, true},
    {3127, "timestamptz_ops", 434, 1184, true},   {3128, "timestamp_ops", 434, 1114, true},
    {4217, "text_pattern_ops", 2095, 25, false},  {4218, "varchar_pattern_ops", 2095, 25, false},
    {4219, "bpchar_pattern_ops", 2097, 1042, false}, {10000, "array_ops", 397, 2277, true},
    {10003, "bool_ops", 424, 16, true},           {10004, "bpchar_ops", 426, 1042, true},
    {10006, "bytea_ops", 428, 17, true},          {10007, "char_ops", 429, 18, true},
    {10009, "cidr_ops", 1974, 869, false},        {10012, "float4_ops", 1970, 700, true},
    {10015, "inet_ops", 1974, 869, true},         {10022, "interval_ops", 1982, 1186, true},
    {10028, "name_ops", 1994, 19, true},          {10034, "record_ops", 2994, 2249, true},
    {10038, "time_ops", 1996, 1083, true},        {10041, "timetz_ops", 2000, 1266, true},
    {10044, "varchar_ops", 1994, 25, false},      {10065, "uuid_ops", 2968, 2950, true},
    {10069, "enum_ops", 3522, 3500, true},        {10088, "jsonb_ops", 4033, 3802, true},
    {10055, "oid8_ops", 6460, 6437, true},
};

// GiST's built-in classes as Postgres 19 numbers them: OID, family, input type, key type.
struct gist_class_row
{
    oid id, family;
    const char* name;
    type_oid type, key;
};
constexpr gist_class_row gist_classes[] = {
    {10062, 2593, "box_ops", types::box, 0},
    {10063, 1029, "point_ops", types::point, types::box},
    {10080, 3919, "range_ops", types::anyrange, 0},
    {10084, 6158, "multirange_ops", types::anymultirange, types::anyrange},
};

// btree_gist's classes, one per type it keys: the type, its class's OID and name.
std::vector<std::tuple<type_oid, oid, std::string>> gist_scalar_classes()
{
    std::vector<std::tuple<type_oid, oid, std::string>> out;
    std::set<oid> seen;
    for (const type_oid t : {types::oid, types::int2, types::int4, types::int8, types::float4, types::float8,
                             types::timestamp, types::timestamptz, types::time, types::timetz, types::date,
                             types::interval, types::money, types::macaddr, types::text, types::bpchar, types::bytea,
                             types::numeric, types::bit, types::varbit, types::uuid, types::macaddr8, types::bool_})
    {
        gin::opclass c{};
        std::string state, msg;
        if (gist::class_for(std::string(), t, std::string(), true, c, state, msg) && seen.insert(gist::class_oid(c, t)).second)
            out.emplace_back(t, gist::class_oid(c, t), gist::class_name(c, t));
    }
    out.emplace_back(types::anyenum, gist::class_oid(gin::opclass::scalar_ops, types::anyenum),
                     gist::class_name(gin::opclass::scalar_ops, types::anyenum));
    return out;
}

// An index part's operator class: the one it names, else its type's default as Postgres picks it.
oid opclass_of(const catalog_view& cat, const std::string& named, type_oid t, const std::string& method = {})
{
    if (method == "gin")
    {
        gin::opclass c{};
        std::string state, msg;
        return gin::class_for(named, t, std::string(), c, state, msg) ? gin::class_oid(c) : 0;
    }
    if (method == "gist")
    {
        gin::opclass c{};
        std::string state, msg;
        return gist::class_for(named, t, std::string(), true, c, state, msg) ? gist::class_oid(c, t) : 0;
    }
    if (method == "hnsw" || method == "ivfflat" || vec::is_vector_type(t))
        if (const oid v = vec::class_oid(method, named, t))
            return v;
    if (!named.empty())
    {
        for (const opclass_row& o : btree_opclasses)
            if (named == o.name)
                return o.id;
        return 0;
    }
    // varchar and cidr reach text's and inet's classes by binary coercion; arrays and enums take the generic ones.
    type_oid in = t == types::varchar ? types::text : t == types::cidr ? types::inet : t;
    if (const type_info* ti = type_of(t); ti && ti->cat == category::array)
        in = 2277;
    else if (!type_of(t) && cat.enum_type(t))
        in = 3500;
    for (const opclass_row& o : btree_opclasses)
        if (o.def && o.intype == in)
            return o.id;
    return 0;
}

// to_regtype, to_regclass, to_regnamespace and to_regrole: the OID `text` names, or none.
std::optional<oid> reg_lookup(const catalog_view& cat, const system_context& cx, std::string_view fn,
                              const std::string& text)
{
    std::vector<std::string> schemas;
    std::string last;
    if (fn == "to_regtype")
    {
        // The name through the grammar of a cast, so every spelling a column type takes is read the same way.
        std::vector<ast::statement_ptr> st;
        ast::parse_error pe;
        if (!ast::parse("SELECT NULL::" + text, st, pe) || st.size() != 1 || st[0]->kind != ast::stmt_kind::select)
            return std::nullopt;
        const auto& sel = *static_cast<const ast::select_statement&>(*st[0]).select;
        if (sel.t != ast::select_stmt::type::simple || sel.targets.size() != 1 ||
            sel.targets[0].value->kind != ast::expr_kind::cast)
            return std::nullopt;
        const ast::type_name& tn = static_cast<const ast::cast_expr&>(*sel.targets[0].value).type;
        if (tn.setof || tn.name.parts.size() > 2)
            return std::nullopt;
        const bool array = tn.array_dims > 0;
        if (tn.name.parts.size() == 2)
            schemas.push_back(tn.name.parts[0]);
        if (tn.name.parts.size() == 1 || tn.name.parts[0] == "pg_catalog")
            if (const type_info* ti = type_by_name(tn.name.last()))
                return array ? (ti->array ? std::optional<oid>(ti->array) : std::nullopt) : std::optional<oid>(ti->oid);
        if (schemas.empty())
            schemas = cx.search_path;
        for (const std::string& sn : schemas)
            if (const schema_desc* sc = cat.schema(sn))
            {
                if (const enum_desc* en = cat.enum_type(sc->id, tn.name.last()))
                    return array ? en->array_id : en->id;
                if (const domain_desc* d = cat.domain(sc->id, tn.name.last()))
                    return array ? d->array_id : d->id;
                if (const relation_desc* r = cat.relation(sc->id, tn.name.last()); r && has_row_type(*r))
                {
                    register_row_type(*r);
                    return array ? row_array_of(*r) : row_type_of(*r);
                }
            }
        return std::nullopt;
    }
    std::vector<std::string> parts = name_parts(text);
    if (parts.empty() || parts.back().empty())
        return std::nullopt;
    if (fn == "to_regnamespace")
    {
        const schema_desc* sc = parts.size() == 1 ? cat.schema(parts[0]) : nullptr;
        return sc ? std::optional<oid>(sc->id) : std::nullopt;
    }
    if (fn == "to_regrole")
    {
        if (parts.size() != 1)
            return std::nullopt;
        for (const role_row& r : all_roles(cat, cx))
            if (r.name == parts[0])
                return r.id;
        return std::nullopt;
    }
    if (parts.size() > 2)
        return std::nullopt;
    if (parts.size() == 2)
        schemas.push_back(parts[0]);
    else
    {
        if (!cx.temp_schema.empty())
            schemas.push_back(cx.temp_schema);
        schemas.push_back("pg_catalog");
        schemas.insert(schemas.end(), cx.search_path.begin(), cx.search_path.end());
    }
    for (const std::string& sn : schemas)
        if (const schema_desc* sc = cat.schema(sn))
            if (const relation_desc* r = cat.relation(sc->id, parts.back()))
                return r->id;
    return std::nullopt;
}

}   // namespace

int btree_class_fit(const catalog_view& cat, const std::string& named, type_oid t)
{
    // varchar and cidr take text's and inet's classes, arrays, enums and ranges the generic ones.
    const range_shape* rs = range_of(t);
    type_oid in = t == types::varchar ? types::text : t == types::cidr ? types::inet : t;
    if (const type_info* ti = type_of(t); ti && ti->cat == category::array)
        in = 2277;
    else if (rs)
        in = rs->oid == t ? types::anyrange : types::anymultirange;
    else if (!type_of(t) && cat.enum_type(t))
        in = 3500;
    for (const opclass_row& o : btree_opclasses)
        if (named == o.name)
            return o.intype == in ? 1 : -1;
    // Postgres' classes of the types the table above leaves out.
    static constexpr std::pair<std::string_view, type_oid> others[] = {
        {"money_ops", types::money}, {"macaddr_ops", types::macaddr}, {"macaddr8_ops", types::macaddr8},
        {"bit_ops", types::bit},     {"varbit_ops", types::varbit},   {"pg_lsn_ops", types::pg_lsn},
        {"range_ops", types::anyrange}, {"multirange_ops", types::anymultirange}};
    for (const auto& [name, type] : others)
        if (named == name)
            return type == in ? 1 : -1;
    for (const opclass_desc& c : cat.opclasses())
        if (c.method == "btree" && c.name == named)
            return c.type == t ? 1 : -1;
    return 0;
}

namespace
{

// The sequences a publication publishes: every one for FOR ALL SEQUENCES, none otherwise.
std::vector<const relation_desc*> sequences_of(const catalog_view& cat, const publication_desc& p)
{
    std::vector<const relation_desc*> out;
    if (p.all_sequences)
        for (const auto& r : cat.relations())
            if (r->k == relation_desc::kind::sequence && !r->temporary && r->schema != pg_catalog_namespace &&
                r->schema != information_schema_namespace)
                out.push_back(r.get());
    return out;
}

}   // namespace

bool catalog_rows(std::string_view name, std::span<const std::optional<std::string>> args, const catalog_view& cat,
                  std::vector<system_row>& out, db_error& err)
{
    if (name == "pg_get_publication_sequences")
    {
        const publication_desc* p = args.empty() || !args[0] ? nullptr : cat.publication(*args[0]);
        if (!p)
        {
            if (!args.empty() && args[0])
                err = db_error{"42704", "publication \"" + *args[0] + "\" does not exist"};
            return p || args.empty() || !args[0];
        }
        for (const relation_desc* r : sequences_of(cat, *p))
            out.push_back({std::to_string(r->id)});
        return true;
    }
    const relation_desc* r = args.empty() || !args[0] ? nullptr
                                                      : cat.relation(static_cast<oid>(std::strtoull(args[0]->c_str(), nullptr, 10)));
    // Postgres answers nothing for a relation that takes no part in partitioning.
    if (!r || (r->k != relation_desc::kind::partitioned && !r->partition_of))
        return true;
    if (name == "pg_partition_ancestors")
    {
        for (const relation_desc* a = r; a; a = a->partition_of ? cat.relation(a->partition_of) : nullptr)
            out.push_back({std::to_string(a->id)});
        return true;
    }
    // pg_partition_tree: breadth first, as find_all_inheritors lists them.
    std::vector<std::pair<const relation_desc*, int>> todo{{r, 0}};
    for (size_t i = 0; i < todo.size(); ++i)
    {
        const auto [t, level] = todo[i];
        out.push_back({std::to_string(t->id),
                       t == r || !t->partition_of ? std::nullopt : std::optional<std::string>(std::to_string(t->partition_of)),
                       t->k == relation_desc::kind::partitioned ? "f" : "t", std::to_string(level)});
        if (t->k == relation_desc::kind::partitioned)
            for (const relation_desc* p : cat.partitions(t->id))
                todo.emplace_back(p, level + 1);
    }
    return true;
}

bool catalog_call(std::string_view name, std::span<const std::optional<std::string>> args, const catalog_view& cat,
                  const system_context& cx, std::optional<std::string>& out, db_error& err)
{
    const auto arg = [&](size_t i) -> std::string { return i < args.size() && args[i] ? *args[i] : std::string(); };
    const auto num = [&](size_t i) -> int64_t { return std::strtoll(arg(i).c_str(), nullptr, 10); };
    const auto relation_of = [&](size_t i) -> const relation_desc* {
        const oid id = static_cast<oid>(num(i));
        if (const relation_desc* r = cat.relation(id))
            return r;
        static thread_local std::shared_ptr<const relation_desc> sys;
        sys = system_relation(id);
        return sys.get();
    };
    const std::string db = cx.database.empty() ? "postgres" : cx.database;
    out.reset();
    if (const size_t hash = name.find('#'); hash != std::string_view::npos)
        return privilege_call(name.substr(0, hash), name.substr(hash + 1), args, cat, cx, out, err);
    if (name == "current_schemas")
    {
        std::string s = "{";
        bool first = true;
        const auto add = [&](const std::string& n) {
            s += (first ? "" : ",") + n;
            first = false;
        };
        // The implicit schemas lead, as fetch_search_path(true) gives them: the temporary one, then pg_catalog.
        if (arg(0) == "t" || arg(0) == "true")
        {
            if (!cx.temp_schema.empty() && cat.schema(cx.temp_schema) &&
                std::find(cx.search_path.begin(), cx.search_path.end(), cx.temp_schema) == cx.search_path.end())
                add(cx.temp_schema);
            add("pg_catalog");
        }
        for (const std::string& p : cx.search_path)
            if (cat.schema(p) && p != "pg_catalog")
                add(p);
        out = s + "}";
    }
    else if (name == "current_schema")
    {
        for (const std::string& p : cx.search_path)
            if (cat.schema(p))
                return out = p, true;
    }
    else if (name == "pg_my_temp_schema")
    {
        const schema_desc* t = cx.temp_schema.empty() ? nullptr : cat.schema(cx.temp_schema);
        out = std::to_string(t ? t->id : 0);
    }
    else if (name == "pg_is_other_temp_schema")
    {
        const schema_desc* t = cat.schema(static_cast<oid>(std::strtoul(arg(0).c_str(), nullptr, 10)));
        out = t && t->name.starts_with("pg_temp_") && t->name != cx.temp_schema ? "t" : "f";
    }
    else if (name == "current_database")
        out = db;
    else if (name == "current_user")
        out = cx.user;
    else if (name == "session_user")
        out = cx.session_user.empty() ? cx.user : cx.session_user;
    else if (name == "version")
        out = "PostgreSQL 19.0 (socketley sql) on x86_64-pc-linux-gnu, compiled by gcc, 64-bit";
    else if (name == "pg_backend_pid")
        out = std::to_string(cx.pid);
    else if (name == "pg_cancel_backend" || name == "pg_terminate_backend")
    {
        const bool end = name == "pg_terminate_backend";
        const int64_t pid = args.empty() || !args[0] ? -1 : std::strtoll(args[0]->c_str(), nullptr, 10);
        const int r = cx.signal && pid >= 0 && pid <= UINT32_MAX ? cx.signal(static_cast<uint32_t>(pid), end) : 0;
        if (r < 0)
        {
            err = end ? db_error{"42501", "permission denied to terminate process"}
                      : db_error{"42501", "permission denied to cancel query"};
            err.detail = std::string("Only roles with privileges of the role whose ") +
                         (end ? "process is being terminated" : "query is being canceled") +
                         " or with privileges of the \"pg_signal_backend\" role may " +
                         (end ? "terminate this process." : "cancel this query.");
            return false;
        }
        out = r > 0 ? "t" : "f";
    }
    else if (name == "pg_table_is_visible")
    {
        const relation_desc* r = relation_of(0);
        // An index is in its table's schema.
        for (const auto& t : cat.relations())
            for (const index_desc& x : t->indexes)
                if (!r && x.id == static_cast<oid>(num(0)))
                    r = t.get();
        out = r && relation_visible(cat, cx, *r) ? "t" : "f";
    }
    else if (name == "pg_type_is_visible")
        out = user_type(cat, cx, static_cast<oid>(num(0))).visible ? "t" : "f";
    // The first schema on the path that holds a function of its name and arguments holds it (pg_catalog's are first).
    else if (name == "pg_function_is_visible")
    {
        const function_desc* f = cat.function(static_cast<oid>(num(0)));
        bool visible = !f;
        if (f)
        {
            const std::vector<type_oid> sig = f->signature();
            for (const std::string& p : cx.search_path)
            {
                const schema_desc* sc = cat.schema(p);
                if (sc && std::any_of(cat.functions().begin(), cat.functions().end(), [&](const function_desc& g) {
                        return g.schema == sc->id && g.name == f->name && g.signature() == sig;
                    }))
                {
                    visible = sc->id == f->schema;
                    break;
                }
            }
        }
        out = visible ? "t" : "f";
    }
    else if (name == "pg_collation_is_visible")
    {
        const collation_desc* c = cat.collation(static_cast<oid>(num(0)));
        bool visible = !c;
        if (c)
            for (const std::string& p : cx.search_path)
                if (const schema_desc* sc = cat.schema(p); sc && cat.collation(sc->id, c->name))
                {
                    visible = sc->id == c->schema;
                    break;
                }
        out = visible ? "t" : "f";
    }
    // Operators, operator classes and families, conversions, text search objects: only pg_catalog's exist here.
    else if (name == "pg_operator_is_visible" || name == "pg_opclass_is_visible" || name == "pg_opfamily_is_visible" ||
             name == "pg_conversion_is_visible" || name == "pg_statistics_obj_is_visible" ||
             name == "pg_ts_config_is_visible" || name == "pg_ts_dict_is_visible" ||
             name == "pg_ts_parser_is_visible" || name == "pg_ts_template_is_visible")
        out = "t";
    // pg_default and pg_global are in the data directory, which Postgres gives as the empty string.
    else if (name == "pg_tablespace_location")
        out = "";
    else if (name == "format_type")
    {
        if (!args.empty() && args[0])
            out = format_type(cat, static_cast<type_oid>(num(0)),
                              args.size() > 1 && args[1] ? static_cast<int32_t>(num(1)) : -1, cx.search_path);
    }
    else if (name == "pg_get_expr")
        out = args.empty() ? std::nullopt : args[0];
    // The top of the tree a partition is in; NULL for a relation that takes no part in partitioning.
    else if (name == "pg_partition_root")
    {
        const relation_desc* r = relation_of(0);
        if (r && (r->k == relation_desc::kind::partitioned || r->partition_of))
        {
            while (r->partition_of)
                if (const relation_desc* up = cat.relation(r->partition_of))
                    r = up;
                else
                    break;
            out = std::to_string(r->id);
        }
    }
    else if (name == "satisfies_hash_partition")
    {
        const relation_desc* r = relation_of(0);
        if (!r || r->k != relation_desc::kind::partitioned || !r->partitioning || r->partitioning->strategy != 'h')
        {
            err = db_error{"22023", "\"" + (r ? r->name : arg(0)) + "\" is not a hash partitioned table"};
            return false;
        }
        if (num(1) <= 0)
        {
            err = db_error{"22023", "modulus for hash partition must be an integer value greater than zero"};
            return false;
        }
        if (num(2) < 0 || num(2) >= num(1))
        {
            err = db_error{"22023", "remainder for hash partition must be less than modulus"};
            return false;
        }
        bool ok = false;
        if (!satisfies_hash(*r, static_cast<uint32_t>(num(1)), static_cast<uint32_t>(num(2)), args.subspan(3), nullptr, ok,
                            err))
            return false;
        out = ok ? "t" : "f";
    }
    // NULL for a relation that is not a partition.
    else if (name == "pg_get_partition_constraintdef")
    {
        if (const relation_desc* r = relation_of(0))
            out = partition_constraint_def(cat, *r);
    }
    // NULL for a table that is not partitioned, as Postgres gives.
    else if (name == "pg_get_partkeydef")
    {
        const relation_desc* r = relation_of(0);
        if (r && r->k == relation_desc::kind::partitioned)
            out = partition_key_text(*r);
    }
    // FULL and NOTHING have no index, as Postgres' rd_replidindex.
    else if (name == "pg_get_replica_identity_index")
    {
        const relation_desc* r = relation_of(0);
        const index_desc* x = r && r->replica_identity != 'f' ? r->identity_index() : nullptr;
        if (x)
            out = std::to_string(x->id);
    }
    else if (name == "pg_get_indexdef")
    {
        const oid id = static_cast<oid>(num(0));
        for (const auto& r : cat.relations())
            for (const index_desc& x : r->indexes)
                if (x.id == id)
                {
                    const int64_t col = args.size() > 1 ? num(1) : 0;
                    const bool pretty = args.size() > 2 && (arg(2) == "t" || arg(2) == "true");
                    if (col > 0 && static_cast<size_t>(col) <= x.columns.size())
                    {
                        const int16_t a = x.columns[static_cast<size_t>(col - 1)];
                        out = a > 0 ? quote_ident(r->columns[static_cast<size_t>(a - 1)].name)
                                    : index_expr(cx, r, x.exprs[static_cast<size_t>(col - 1)], pretty, false);
                    }
                    else
                        out = index_def(cat, cx, r, x, pretty);
                }
    }
    else if (name == "pg_get_constraintdef")
    {
        const oid id = static_cast<oid>(num(0));
        for (const domain_desc& d : cat.domains())
        {
            if (d.not_null && d.not_null_id == id)
                return out = "NOT NULL", true;
            for (const domain_desc::check& k : d.checks)
                if (k.id == id)
                {
                    const bool pretty = args.size() > 1 && (arg(1) == "t" || arg(1) == "true");
                    const std::optional<std::string> t =
                        cx.rule ? cx.rule(domain_value_relation(d), k.sql, pretty, true) : std::nullopt;
                    out = "CHECK (" + (t ? *t : domain_check_text(k.sql)) + ")" + (k.validated ? "" : " NOT VALID");
                    return true;
                }
        }
        for (const auto& r : cat.relations())
            for (const constraint_desc& c : r->constraints)
                if (c.id == id)
                {
                    out = constraint_def(cat, *r, c, cx.search_path);
                    // Pretty: a CHECK's expression loses the parentheses around it all, as ruleutils' PRETTY_PAREN.
                    const std::string& x = c.check_sql.value_or("");
                    if (c.k == constraint_desc::kind::check && args.size() > 1 && arg(1) == "t" && x.size() > 2 &&
                        x.front() == '(' && x.back() == ')')
                    {
                        int depth = 0;
                        size_t close = 0;
                        for (size_t i = 0; i < x.size(); ++i)
                            if (x[i] == '(')
                                ++depth;
                            else if (x[i] == ')' && --depth == 0)
                            {
                                close = i;
                                break;
                            }
                        if (close == x.size() - 1)
                            out = "CHECK " + x + out->substr(7 + x.size() + 1);
                    }
                }
    }
    else if (name == "text_regclass")
    {
        const std::string s = arg(0);
        const bool number = !s.empty() && std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
        const std::optional<oid> id = number ? std::optional<oid>(static_cast<oid>(std::strtoull(s.c_str(), nullptr, 10)))
                                             : reg_lookup(cat, cx, "to_regclass", s);
        if (!id)
        {
            // The name as it was read: unquoted parts folded, quoted ones kept, as regclassin reports it.
            std::string read;
            for (const std::string& part : name_parts(s))
                read += (read.empty() ? "" : ".") + part;
            err = db_error{"42P01", "relation \"" + read + "\" does not exist"};
            return false;
        }
        out = std::to_string(*id);
    }
    else if (name == "to_regtype" || name == "to_regclass" || name == "to_regnamespace" || name == "to_regrole")
    {
        if (const std::optional<oid> id = reg_lookup(cat, cx, name, arg(0)))
            out = std::to_string(*id);
    }
    else if (name == "to_regdatabase" || name == "regroleout" || name == "regdatabaseout")
    {
        reg_globals g;
        g.global = cx.global.get();
        g.accounts = cx.accounts.get();
        g.database = cx.database;
        const type_oid t = name == "regroleout" ? types::regrole : types::regdatabase;
        if (name == "to_regdatabase")
        {
            const std::vector<std::string> parts = name_parts(arg(0));
            if (const std::optional<oid> id = parts.size() == 1 ? reg_in(t, cat, g, parts[0]) : std::nullopt)
                out = std::to_string(*id);
        }
        else
        {
            const oid id = static_cast<oid>(std::strtoull(arg(0).c_str(), nullptr, 10));
            const std::optional<std::string> n = id ? reg_out(t, cat, g, id) : std::optional<std::string>("-");
            out = n ? *n : arg(0);
        }
    }
    else if (name == "acldefault")
    {
        // The ACL an object of the kind (pg_class' 'r', 's', a schema's 'n' ...) starts with under its owner.
        const oid owner = static_cast<oid>(num(1));
        std::string who = "unknown (OID=" + std::to_string(owner) + ")";
        for (const role_row& r : all_roles(cat, cx))
            if (r.id == owner)
                who = r.name;
        const std::string k = arg(0);
        if (k == "r" || k == "s" || k == "n" || k == "d")
            out = acl_items_text(default_acl(0, k == "r"   ? acl::object::table
                                                : k == "s" ? acl::object::sequence
                                                : k == "n" ? acl::object::schema
                                                           : acl::object::database,
                                             who));
        else
        {
            // The kinds without objects of their own here, as Postgres' acldefault writes them.
            const std::string o = who, rights = k == "f" ? "X" : k == "T" || k == "L" ? "U" : k == "l" ? "rw" : "U";
            out = k == "f" || k == "T" || k == "L" ? "{=" + rights + "/" + o + "," + o + "=" + rights + "/" + o + "}"
                  : k == "p"                       ? std::string("{}")
                                                   : "{" + o + "=" + rights + "/" + o + "}";
        }
    }
    else if (name == "pg_get_userbyid")
    {
        const oid id = static_cast<oid>(num(0));
        out = "unknown (OID=" + std::to_string(id) + ")";
        for (const role_row& r : all_roles(cat, cx))
            if (r.id == id)
                out = r.name;
    }
    else if (name == "obj_description" || name == "col_description")
    {
        const oid id = static_cast<oid>(num(0));
        const int64_t sub = name == "col_description" ? num(1) : 0;
        for (const comment_desc* c : cat.comments(id))
            if (c->sub == sub)
                out = c->text;
        if (!out && id == public_namespace && sub == 0 && name == "obj_description")
            out = "standard public schema";
    }
    else if (name.starts_with("pg_get_function"))
    {
        // A user's function; NULL for a built-in's OID, as for one that is none.
        if (const function_desc* f = cat.function(static_cast<oid>(num(0))))
        {
            if (name == "pg_get_functiondef")
                out = function_definition(cat, *f, cx.search_path);
            else if (name == "pg_get_function_result")
                out = function_result(cat, *f, cx.search_path);
            else if (name == "pg_get_function_sqlbody")
            {
                if (sql_standard_body(*f))
                    out = f->body;
            }
            else
                out = function_arguments(cat, *f, cx.search_path, name == "pg_get_function_identity_arguments");
        }
    }
    else if (name == "pg_get_triggerdef")
    {
        for (const auto& r : cat.relations())
            for (const trigger_desc& tg : r->triggers)
                if (tg.id == static_cast<oid>(num(0)))
                    out = trigger_definition(cat, *r, tg, cx.search_path);
    }
    else if (name == "pg_get_viewdef")
    {
        if (const relation_desc* r = relation_of(0);
            r && (r->k == relation_desc::kind::view || r->k == relation_desc::kind::materialized_view))
            out = r->view_sql;
    }
    else if (name == "pg_get_ruledef")
    {
        // The one rule a relation has: a view's _RETURN, as pg_rewrite lists it; NULL for an OID that is none.
        if (num(0) % 1000 == 0)
            if (const relation_desc* r = cat.relation(static_cast<oid>(num(0) / 1000)); r && has_rule(*r))
                out = "CREATE RULE \"_RETURN\" AS\n    ON SELECT TO " + quote_identifier(r->name) + " DO INSTEAD  " +
                      r->view_sql + ";";
    }
    else if (name == "pg_encoding_to_char")
        out = num(0) == 6 ? "UTF8" : num(0) == 0 ? "SQL_ASCII" : "";
    else if (name == "pg_char_to_encoding")
        out = arg(0) == "UTF8" || arg(0) == "utf8" ? "6" : arg(0) == "SQL_ASCII" ? "0" : "-1";
    else if (name == "getdatabaseencoding")
        out = "UTF8";
    // An object as pg_describe_object names it: relations, functions, types, schemas and extensions; NULL otherwise.
    else if (name == "pg_describe_object")
    {
        const oid cls = static_cast<oid>(num(0)), id = static_cast<oid>(num(1));
        const auto qualified = [&](oid schema, const std::string& nm) {
            const schema_desc* sc = cat.schema(schema);
            const bool on_path = schema == pg_catalog_namespace ||
                                 (sc && std::find(cx.search_path.begin(), cx.search_path.end(), sc->name) !=
                                            cx.search_path.end());
            return on_path || !sc ? quote_identifier(nm) : quote_identifier(sc->name) + "." + quote_identifier(nm);
        };
        if (cls == 1259)
        {
            if (const relation_desc* r = cat.relation(id))
            {
                using K = relation_desc::kind;
                const char* what = r->k == K::view                ? "view "
                                   : r->k == K::materialized_view ? "materialized view "
                                   : r->k == K::sequence          ? "sequence "
                                   : r->k == K::composite         ? "type "
                                                                  : "table ";
                out = what + qualified(r->schema, r->name);
            }
            else
                for (const auto& r : cat.relations())
                    for (const index_desc& x : r->indexes)
                        if (x.id == id)
                            out = "index " + qualified(r->schema, x.name);
        }
        else if (cls == 1255)
        {
            if (const function_desc* f = cat.function(id))
            {
                std::string a;
                for (const type_oid at : f->signature())
                    a += (a.empty() ? "" : ",") + format_type(cat, at, -1, cx.search_path);
                out = std::string(f->procedure ? "procedure " : "function ") + qualified(f->schema, f->name) + "(" + a + ")";
            }
        }
        else if (cls == 1247)
        {
            if (const std::string ty = format_type(cat, static_cast<type_oid>(id), -1, cx.search_path); !ty.empty() && ty != "???")
                out = "type " + ty;
        }
        else if (cls == 2615)
        {
            for (const schema_desc& sc : cat.schemas())
                if (sc.id == id)
                    out = "schema " + quote_identifier(sc.name);
        }
        else if (cls == 3079)
        {
            if (id == 13677)
                out = "extension plpgsql";
            for (const extension_desc& x : cat.extensions())
                if (x.id == id)
                    out = "extension " + quote_identifier(x.name);
        }
    }
    else if (name == "pg_get_serial_sequence")
    {
        // The table by the rules of an identifier, quotes kept and the rest folded; the column as written.
        const std::vector<std::string> parts = name_parts(arg(0));
        const std::string tn = parts.empty() ? std::string() : parts.back();
        const std::string sch = parts.size() == 2 ? parts[0] : std::string();
        const relation_desc* t = parts.size() == 1 ? cat.resolve(tn, cx.search_path)
                                 : parts.size() == 2 && cat.schema(sch) ? cat.relation(cat.schema(sch)->id, tn)
                                                                        : nullptr;
        if (!t)
        {
            err = db_error{"42P01", "relation \"" + (sch.empty() ? tn : sch + "." + tn) + "\" does not exist"};
            return false;
        }
        const column_desc* c = t->column(arg(1));
        if (!c)
        {
            err = db_error{"42703", "column \"" + arg(1) + "\" of relation \"" + t->name + "\" does not exist"};
            return false;
        }
        for (const auto& r : cat.relations())
            if (r->sequence && r->sequence->owned_by_relation == t->id && r->sequence->owned_by_column == c->attnum)
                out = quote_identifier(schema_name(cat, r->schema)) + "." + quote_identifier(r->name);
    }
    else
    {
        err = db_error{"42883", "function " + std::string(name) + " is not kept by the catalog"};
        return false;
    }
    return true;
}

// A foreign key's conindid: the referenced table's unique index over its columns, the lowest OID first, as Postgres
// picks it (the drivers' getImportedKeys join on it).
static oid referenced_index(const catalog_view& cat, const constraint_desc& c)
{
    const relation_desc* ref = cat.relation(c.ref_relation);
    if (!ref)
        return 0;
    std::vector<int16_t> want = c.ref_columns;
    std::sort(want.begin(), want.end());
    oid best = 0;
    for (const index_desc& ix : ref->indexes)
    {
        if (!ix.unique || ix.where_sql || !ix.valid || (best && ix.id > best))
            continue;
        std::vector<int16_t> have = ix.columns;
        std::sort(have.begin(), have.end());
        if (have == want)
            best = ix.id;
    }
    return best;
}

namespace
{

// The roles and databases regrole and regdatabase reach, each with its OID, until `each` says stop.
template <class F>
void each_global(type_oid t, const catalog_view& cat, const reg_globals& g, F each)
{
    if (t == types::regdatabase)
    {
        if (!g.global)
        {
            each(oid{16384}, std::string_view(g.database));
            return;
        }
        for (const database_desc& d : g.global->databases())
            if (!d.part_of && !each(d.id, std::string_view(d.name)))
                return;
        return;
    }
    if (!each(oid{10}, bootstrap_role) || !each(pg_database_owner_oid, std::string_view("pg_database_owner")))
        return;
    const catalog_view& rc = role_catalog(cat, g.global);
    for (const role_desc& r : rc.roles())
        if (!each(r.id, std::string_view(r.name)))
            return;
    if (g.accounts)
        for (const account_role& a : *g.accounts)
            if (!each(role_oid(rc, a.name), std::string_view(a.name)))
                return;
}

}   // namespace

std::optional<oid> reg_in(type_oid t, const catalog_view& cat, const reg_globals& g, std::string_view name)
{
    std::optional<oid> out;
    each_global(t, cat, g, [&](oid id, std::string_view n) {
        if (n == name)
            out = id;
        return !out;
    });
    return out;
}

std::optional<std::string> reg_out(type_oid t, const catalog_view& cat, const reg_globals& g, oid id)
{
    std::optional<std::string> out;
    each_global(t, cat, g, [&](oid i, std::string_view n) {
        if (i == id)
            out = quote_identifier(n);
        return !out;
    });
    return out;
}

oid role_oid(const catalog_view& cat, std::string_view name)
{
    if (const role_desc* r = cat.role(name))
        return r->id;
    return role_oid(name);
}

oid role_oid(std::string_view name)
{
    // Only the bootstrap role is 10: a second role there would make every join on an owner give two rows.
    if (name == "socketley")
        return 10;
    // FNV-1a into the range Postgres gives roles a user makes.
    uint32_t h = 2166136261u;
    for (const char c : name)
        h = (h ^ static_cast<uint8_t>(c)) * 16777619u;
    return 16384 + h % 1000000;
}

namespace
{

// The tables a publication publishes, as Postgres' GetPublicationRelations finds them: its own, those of its
// schemas, or every table outside the system schemas; each with its column list and row filter, if it names one.
struct published_table
{
    const relation_desc* rel;
    const publication_desc::table* own;
};

// An element of an array's text form, quoted as array_out quotes it.
std::string quote_array_item(std::string_view v)
{
    const bool plain = !v.empty() && v.find_first_of("{},\"\\ \t\n") == std::string_view::npos &&
                       !(v.size() == 4 && (v[0] | 0x20) == 'n' && (v[1] | 0x20) == 'u' && (v[2] | 0x20) == 'l' &&
                         (v[3] | 0x20) == 'l');
    if (plain)
        return std::string(v);
    std::string q = "\"";
    for (const char c : v)
    {
        if (c == '"' || c == '\\')
            q += '\\';
        q += c;
    }
    return q + "\"";
}

std::vector<published_table> tables_of(const catalog_view& cat, const publication_desc& p)
{
    std::vector<published_table> out;
    for (const auto& sp : cat.relations())
    {
        const relation_desc& r = *sp;
        if (r.k != relation_desc::kind::table || r.temporary || r.schema == pg_catalog_namespace ||
            r.schema == information_schema_namespace)
            continue;
        const publication_desc::table* own = nullptr;
        for (const auto& pt : p.tables)
            if (pt.relation == r.id)
                own = &pt;
        const bool schema = std::any_of(p.schemas.begin(), p.schemas.end(), [&](const auto& x) { return x.second == r.schema; });
        if (own || schema || p.all_tables)
            out.push_back({&r, own});
    }
    return out;
}

// The columns a publication sends of `r`: its list, else every column but the dropped (and the generated ones,
// unless it publishes stored generated columns).
std::vector<int16_t> published_columns(const relation_desc& r, const publication_desc& p, const publication_desc::table* own)
{
    if (own && !own->columns.empty())
        return own->columns;
    std::vector<int16_t> cols;
    for (const column_desc& c : r.columns)
        if (!c.dropped && (!c.generated_sql || p.generated == 's'))
            cols.push_back(c.attnum);
    return cols;
}

}   // namespace

bool publication_tables(const catalog_view& cat, const std::vector<std::string>& names, std::vector<system_row>& out,
                        std::string& missing)
{
    for (const std::string& name : names)
    {
        const publication_desc* p = cat.publication(name);
        if (!p)
            return missing = name, false;
        for (const published_table& pt : tables_of(cat, *p))
        {
            std::string attrs;
            for (const int16_t a : published_columns(*pt.rel, *p, pt.own))
                attrs += (attrs.empty() ? "" : " ") + std::to_string(a);
            out.push_back({n(p->id), n(pt.rel->id), t(std::move(attrs)), pt.own && pt.own->where ? t(*pt.own->where) : null});
        }
    }
    return true;
}

bool system_rows(uint32_t relation, const catalog_view& cat, const system_context& cx, std::vector<system_row>& out)
{
    const auto sys = system_relation(relation);
    if (!sys)
        return false;
    out.clear();
    const std::string& name = sys->name;
    const std::string db = cx.database.empty() ? "postgres" : cx.database;
    if (name == "pg_namespace")
    {
        for (const schema_desc& s : cat.schemas())
        {
            // public is pg_database_owner's while its owner is the bootstrap one, as Postgres 15 makes it.
            const bool dbo = s.id == public_namespace && s.owner == bootstrap_role;
            out.push_back({n(s.id), t(s.name),
                           n(dbo ? pg_database_owner_oid : role_oid(role_catalog(cat, cx.global.get()), s.owner)),
                           dbo ? t(public_acl(acl_of(cat, s.id, acl::object::schema, s.owner)))
                               : acl_text(cat, s.id, acl::object::schema, s.owner)});
        }
    }
    else if (name == "pg_prepared_xacts")
    {
        if (cx.txns)
            for (const auto& [gid, x] : cx.txns->prepared())
            {
                // A shard's participant in another's transaction is no user's prepared transaction.
                if (!x.holder || txn_manager::is_participant(gid))
                    continue;
                datum d{};
                d.i64 = x.at_us;
                std::string when;
                to_text({types::timestamptz, -1}, d, when, nullptr);
                out.push_back({t(std::to_string(x.txid)), t(gid), t(std::move(when)), t(x.owner), t(cx.database)});
            }
    }
    else if (name == "pg_cursors")
    {
        std::vector<cursor_activity> all = cx.cursors ? cx.cursors() : std::vector<cursor_activity>{};
        for (const cursor_activity& c : all)
        {
            datum d{};
            d.i64 = c.created;
            std::string when;
            to_text({types::timestamptz, -1}, d, when, nullptr);
            out.push_back({t(c.name), t(c.statement), b(c.holdable), b(c.binary), b(c.scrollable), t(std::move(when))});
        }
    }
    else if (name == "pg_stat_activity")
    {
        const auto when = [](int64_t us) {
            if (!us)
                return null;
            datum d{};
            d.i64 = us;
            std::string s;
            to_text({types::timestamptz, -1}, d, s, nullptr);
            return t(std::move(s));
        };
        const catalog_view& rc = role_catalog(cat, cx.global.get());
        std::vector<backend_activity> all = cx.backends ? cx.backends() : std::vector<backend_activity>{};
        for (const backend_activity& a : all)
        {
            const database_desc* d = cx.global ? cx.global->database(a.database) : nullptr;
            // Another role's session shows who and where, not what: Postgres' "<insufficient privilege>".
            const bool see = cx.superuser || a.user == cx.user;
            out.push_back({d ? n(d->id) : null, t(a.database), n(a.pid), null, n(role_oid(rc, a.user)), t(a.user),
                           t(a.application_name), see && !a.client_addr.empty() ? t(a.client_addr) : null, null,
                           see ? n(a.client_port) : null, see ? when(a.backend_start) : null,
                           see ? when(a.xact_start) : null, see ? when(a.query_start) : null,
                           see ? when(a.state_change) : null, null, null, see ? t(a.state) : null, null, null, null,
                           t(see ? a.query : "<insufficient privilege>"), t("client backend")});
        }
    }
    else if (name == "pg_publication_tables")
    {
        for (const publication_desc& p : cat.publications())
            for (const published_table& pt : tables_of(cat, p))
            {
                std::string names = "{";
                bool first = true;
                for (const int16_t a : published_columns(*pt.rel, p, pt.own))
                    if (a > 0 && static_cast<size_t>(a) <= pt.rel->columns.size())
                    {
                        names += (first ? "" : ",") + quote_array_item(pt.rel->columns[static_cast<size_t>(a - 1)].name);
                        first = false;
                    }
                const schema_desc* sc = cat.schema(pt.rel->schema);
                // The row filter as pg_get_expr prints it, which the view's definition calls.
                cell filter = null;
                if (pt.own && pt.own->where)
                    for (const auto& r : cat.relations())
                        if (r.get() == pt.rel)
                            filter = t(index_expr(cx, r, *pt.own->where, false, true));
                out.push_back({t(p.name), t(sc ? sc->name : std::string()), t(pt.rel->name), t(names + "}"), filter});
            }
    }
    else if (name == "pg_publication_sequences")
    {
        for (const publication_desc& p : cat.publications())
            for (const relation_desc* r : sequences_of(cat, p))
            {
                const schema_desc* sc = cat.schema(r->schema);
                out.push_back({t(p.name), t(sc ? sc->name : std::string()), t(r->name)});
            }
    }
    else if (name == "pg_stat_replication_slots")
    {
        if (cx.slot_stats)
            for (system_row& r : cx.slot_stats())
                out.push_back(std::move(r));
    }
    else if (name == "pg_stat_replication")
    {
        const auto when = [](int64_t us) {
            if (!us)
                return null;
            datum d{};
            d.i64 = us;
            std::string s;
            to_text({types::timestamptz, -1}, d, s, nullptr);
            return t(std::move(s));
        };
        const auto lsn = [](uint64_t at) { return t(pg::pg_lsn_text(at)); };
        const catalog_view& rc = role_catalog(cat, cx.global.get());
        for (const sender_activity& w : cx.senders ? cx.senders() : std::vector<sender_activity>{})
        {
            // Another role's stream shows who, not where or how far, as Postgres shows it without pg_read_all_stats.
            const bool see = cx.superuser || w.user == cx.user;
            out.push_back({n(w.pid), n(role_oid(rc, w.user)), t(w.user), t(w.application_name),
                           see && !w.client_addr.empty() ? t(w.client_addr) : null, null,
                           see ? n(w.client_port) : null, see ? when(w.backend_start) : null, null,
                           see ? t(w.catchup ? "catchup" : "streaming") : null, see ? lsn(w.sent) : null,
                           see ? lsn(w.write) : null, see ? lsn(w.flush) : null, see ? lsn(w.apply) : null, null, null,
                           null, see ? n(0) : null, see ? t("async") : null, see ? when(w.reply_time) : null});
        }
    }
    else if (name == "pg_replication_slots")
    {
        if (cx.slots)
            for (system_row& r : cx.slots())
                out.push_back(std::move(r));
    }
    else if (name == "pg_stat_lock")
    {
        // Postgres' lock types in its order: a table's lock is a relation's, a row's wait one for its transaction.
        static constexpr std::pair<const char*, int> kinds[] = {
            {"relation", int(lock_kind::table)}, {"extend", -1}, {"frozenid", -1}, {"page", -1}, {"tuple", -1},
            {"transactionid", int(lock_kind::row)}, {"virtualxid", -1}, {"spectoken", -1}, {"object", -1},
            {"userlock", -1}, {"advisory", int(lock_kind::advisory)}, {"applytransaction", -1}};
        datum since{};
        since.i64 = cx.locks ? cx.locks->since() : 0;
        std::string reset;
        to_text({types::timestamptz, -1}, since, reset, nullptr);
        for (const auto& [kind, k] : kinds)
        {
            lock_manager::long_waits w;
            if (cx.locks && k >= 0)
                w = cx.locks->long_waits_of(static_cast<lock_kind>(k));
            datum ms{};
            ms.f64 = double(w.wait_us) / 1000;
            std::string time;
            to_text({types::float8, -1}, ms, time, nullptr);
            out.push_back({t(kind), n(static_cast<int64_t>(w.waits)), t(std::move(time)), t("0"), cx.locks ? t(reset) : null});
        }
    }
    else if (name == "pg_stat_recovery")
    {
        // A mirror replays the owner's log as a standby replays WAL, never paused and never promoted.
        if (cx.replayed)
        {
            const std::string at = pg::pg_lsn_text(*cx.replayed);
            out.push_back({b(false), t(at), t(at), t("1"), t(at), t("1"), null, null, t("not paused")});
        }
    }
    else if ((name.starts_with("pg_stat_") && (name.ends_with("_tables") || name.ends_with("_indexes"))) ||
             (name.starts_with("pg_statio_") && name.ends_with("_tables")))
    {
        const auto when = [](int64_t us) {
            if (!us)
                return null;
            datum d{};
            d.i64 = us;
            std::string s;
            to_text({types::timestamptz, -1}, d, s, nullptr);
            return t(std::move(s));
        };
        const auto ms = [](double v) {
            datum d{};
            d.f64 = v;
            std::string s;
            to_text({types::float8, -1}, d, s, nullptr);
            return t(std::move(s));
        };
        const auto count = [](uint64_t v) { return n(static_cast<int64_t>(v)); };
        const bool statio = name.starts_with("pg_statio_");
        const bool all = name.starts_with("pg_stat_all_") || name.starts_with("pg_statio_all_");
        const bool sys = name.starts_with("pg_stat_sys_") || name.starts_with("pg_statio_sys_");
        const bool indexes = name.ends_with("_indexes");
        static const rel_stats none{};
        const auto of = [&](const rel_stats_map* m, tree_id tree) -> const rel_stats& {
            if (!m || !tree)
                return none;
            const auto it = m->find(tree);
            return it == m->end() ? none : it->second;
        };
        for (const auto& r : all_relations(cat))
        {
            // Postgres' relkinds r, t, m (and p for the tables): our tables, materialized views, the catalog's tables.
            const bool catalog_table = r->k == relation_desc::kind::system && std::string_view(relkind(*r)) == "r";
            if (r->k != relation_desc::kind::table && r->k != relation_desc::kind::materialized_view && !catalog_table)
                continue;
            const std::string schema = schema_name(cat, r->schema);
            const bool is_sys = schema == "pg_catalog" || schema == "information_schema" || schema.starts_with("pg_toast");
            if (!all && is_sys != sys)
                continue;
            if (indexes)
            {
                for (const index_desc& x : r->indexes)
                {
                    const rel_stats& st = of(cx.rel_stats ? &cx.rel_stats->indexes : nullptr, x.primary ? r->tree : x.tree);
                    out.push_back({n(r->id), n(x.id), t(schema), t(r->name), t(x.name), count(st.idx_scan),
                                   when(st.last_idx_scan), count(st.idx_tup_read), count(st.idx_tup_fetch),
                                   when(st.stats_reset)});
                }
                continue;
            }
            const rel_stats& st = of(cx.rel_stats ? &cx.rel_stats->tables : nullptr, r->tree);
            // A table without an index has no index scans: NULL, as Postgres shows.
            const bool keyed = !r->indexes.empty();
            // Blocks are not counted per table, so 0 as with track_counts off; no TOAST table, so its columns NULL.
            if (statio)
            {
                out.push_back({n(r->id), t(schema), t(r->name), t("0"), t("0"), keyed ? t("0") : null,
                               keyed ? t("0") : null, null, null, null, null, null});
                continue;
            }
            out.push_back({n(r->id), t(schema), t(r->name), count(st.seq_scan), when(st.last_seq_scan),
                           count(st.seq_tup_read), keyed ? count(st.idx_scan) : null,
                           keyed ? when(st.last_idx_scan) : null, keyed ? count(st.idx_tup_fetch) : null,
                           count(st.n_tup_ins), count(st.n_tup_upd), count(st.n_tup_del), t("0"), t("0"),
                           count(st.n_live_tup), count(st.n_dead_tup), count(st.n_mod_since_analyze),
                           count(st.n_ins_since_vacuum), when(st.last_vacuum), when(st.last_autovacuum),
                           when(st.last_analyze), when(st.last_autoanalyze), count(st.vacuum_count),
                           count(st.autovacuum_count), count(st.analyze_count), count(st.autoanalyze_count),
                           ms(st.total_vacuum_ms), ms(st.total_autovacuum_ms), ms(st.total_analyze_ms),
                           ms(st.total_autoanalyze_ms), when(st.stats_reset)});
        }
    }
    else if (name == "pg_stat_database")
    {
        // What the databases count; what nothing counts here (temporary files, session times) is 0, as Postgres shows
        // it with that tracking off.  The row of datid 0 is the shared catalogs', none of which this runtime has.
        const std::vector<database_activity> all = cx.databases ? cx.databases() : std::vector<database_activity>{};
        const std::vector<backend_activity> sessions = cx.backends ? cx.backends() : std::vector<backend_activity>{};
        const auto u = [](uint64_t v) { return n(static_cast<int64_t>(v)); };
        const auto row = [&](oid id, const std::string* d) {
            static const database_activity none{};
            const database_activity* a = &none;
            int64_t backends = 0;
            if (d)
            {
                for (const database_activity& x : all)
                    if (x.name == *d)
                        a = &x;
                for (const backend_activity& s : sessions)
                    backends += s.database == *d;
            }
            const cell z = t("0");
            out.push_back({n(id), d ? t(*d) : null, n(backends), u(a->xact_commit), u(a->xact_rollback),
                           u(a->blks_read), u(a->blks_hit), u(a->tup_returned), u(a->tup_fetched), u(a->tup_inserted),
                           u(a->tup_updated), u(a->tup_deleted), z, z, z, u(a->deadlocks), z, null, z, z, z, z, z, z,
                           z, z, z, z, z, null});
        };
        row(0, nullptr);
        if (!cx.global)
            row(16384, &db);
        else
            for (const database_desc& d : cx.global->databases())
                if (!d.part_of)
                    row(d.id, &d.name);
    }
    else if (name == "pg_locks")
    {
        if (cx.lock_rows)
            out = cx.lock_rows();
    }
    else if (name == "pg_stat_archiver")
    {
        // archive_mode is off: nothing archived and nothing failed.
        out.push_back({t("0"), null, null, t("0"), null, null, null});
    }
    else if (name == "pg_stat_bgwriter" || name == "pg_stat_checkpointer")
    {
        // No background writer: the checkpoint writes the dirty pages, and the pages read are the buffers allocated.
        uint64_t read = 0, checkpoints = 0;
        if (cx.databases)
            for (const database_activity& a : cx.databases())
            {
                read += a.blks_read;
                checkpoints += a.checkpoints;
            }
        const cell z = t("0");
        if (name == "pg_stat_bgwriter")
            out.push_back({z, z, n(static_cast<int64_t>(read)), null});
        else
            // A checkpoint begins when the log since the last one reaches its bound, as max_wal_size requests one.
            out.push_back({z, n(static_cast<int64_t>(checkpoints)), n(static_cast<int64_t>(checkpoints)), z, z, z, z, z,
                           z, z, null});
    }
    else if (name == "pg_stat_database_conflicts")
    {
        // A mirror replays without the conflicts a standby's recovery meets: every count 0.
        const auto row = [&](oid id, const std::string& d) {
            out.push_back({n(id), t(d), t("0"), t("0"), t("0"), t("0"), t("0"), t("0"), null});
        };
        if (!cx.global)
            row(16384, db);
        else
            for (const database_desc& d : cx.global->databases())
                if (!d.part_of)
                    row(d.id, d.name);
    }
    else if (name == "pg_wait_events")
    {
        static constexpr const char* events[][3] = {
#include "db_wait_events.inc"
        };
        for (const auto& [type, ev, description] : events)
            out.push_back({t(type), t(ev), t(description)});
    }
    else if (name == "pg_available_extensions")
    {
        for (const builtin_extension& x : builtin_extensions)
        {
            const extension_desc* in = cat.extension(x.name);
            const bool installed = x.name == "plpgsql" || in;
            // Built into the binary, as Postgres names the extensions of its own directory.
            out.push_back({t(std::string(x.name)), t(std::string(x.version)),
                           installed ? t(in ? in->version : std::string(x.version)) : null, t("$system"),
                           t(std::string(x.comment))});
        }
    }
    else if (name == "pg_extension")
    {
        // plpgsql is in every database, as Postgres installs it; the others are what CREATE EXTENSION recorded.
        out.push_back({n(13677), t("plpgsql"), n(10), n(pg_catalog_namespace), b(false), t("1.0"), null, null});
        for (const extension_desc& x : cat.extensions())
            out.push_back({n(x.id), t(x.name), n(role_oid(role_catalog(cat, cx.global.get()), x.owner)), n(x.schema),
                           b(true), t(x.version), null, null});
    }
    else if (name == "pg_publication")
    {
        for (const publication_desc& x : cat.publications())
            out.push_back({n(x.id), t(x.name), n(role_oid(role_catalog(cat, cx.global.get()), x.owner)), b(x.all_tables),
                           b(x.all_sequences), b(x.insert), b(x.update), b(x.remove), b(x.truncate), b(x.via_root), ch(x.generated)});
    }
    else if (name == "pg_publication_rel")
    {
        for (const publication_desc& x : cat.publications())
            for (const auto& r : x.tables)
                out.push_back({n(r.id), n(x.id), n(r.relation), b(false), r.where ? t(*r.where) : null,
                               r.columns.empty() ? null : array(r.columns)});
    }
    else if (name == "pg_publication_namespace")
    {
        for (const publication_desc& x : cat.publications())
            for (const auto& [id, nsp] : x.schemas)
                out.push_back({n(id), n(x.id), n(nsp)});
    }
    else if (name == "pg_enum")
    {
        for (const enum_desc& e : cat.enums())
            for (size_t k = 0; k < e.labels.size(); ++k)
            {
                // Postgres' first labels sort as 1, 2, 3 ...; a label added between two takes a fraction.
                char buf[32];
                const auto r = std::to_chars(buf, buf + sizeof buf, static_cast<float>(e.positions[k] / 65536.0));
                out.push_back({n(0x60000000 + ((e.id >> 1) & 0x7fff) * 4096 + static_cast<int64_t>(k % 4096)),
                               n(e.id), t(std::string(buf, r.ptr)), t(e.labels[k])});
            }
    }
    else if (name == "pg_class")
    {
        for (const auto& r : all_relations(cat))
        {
            int16_t checks = 0;
            for (const constraint_desc& c : r->constraints)
                checks += c.k == constraint_desc::kind::check;
            const char* kind = relkind(*r);
            const relation_desc* part_parent = r->partition_of ? cat.relation(r->partition_of) : nullptr;
            const bool parted = r->k == relation_desc::kind::partitioned;
            out.push_back({n(r->id), t(r->name), n(r->schema), n(has_row_type(*r) ? row_type_of(*r) : 0), n(0),
                           n(role_oid(role_catalog(cat, cx.global.get()), r->owner)),
                           n(r->k == relation_desc::kind::table || r->k == relation_desc::kind::materialized_view ? 2 : 0),
                           n(r->id), n(0),
                           n(static_cast<int64_t>(r->pages)), t(r->rows < 0 ? "-1" : std::to_string(r->rows)), n(0), n(0), n(0),
                           b(!r->indexes.empty()), b(false), t(r->temporary ? "t" : "p"), t(kind),
                           n(static_cast<int64_t>(r->columns.size())), n(checks), b(has_rule(*r)), b(!r->triggers.empty()),
                           b(parted && !cat.partitions(r->id).empty()),
                           b(r->row_security), b(r->force_row_security), b(r->populated), t(std::string(1, r->replica_identity)),
                           b(part_parent != nullptr), n(0), n(0), n(0),
                           acl_text(cat, r->id,
                                    r->k == relation_desc::kind::sequence ? acl::object::sequence : acl::object::table,
                                    r->owner),
                           null, part_parent ? t(bound_text(*part_parent, r->bound)) : null});
            // An index counts its table's rows, none before an ANALYZE, as CREATE INDEX leaves it; its metapage is one.
            for (const index_desc& x : r->indexes)
                out.push_back({n(x.id), t(x.name), n(r->schema), n(0), n(0), n(role_oid(role_catalog(cat, cx.global.get()), r->owner)), n(x.am == "btree" ? 403 : x.method == "hash" || x.am == "hash" ? 405 : x.method == "gin" ? 2742 : x.method == "gist" ? 783 : x.method == "hnsw" ? vec::hnsw_am : x.method == "ivfflat" ? vec::ivfflat_am : 403), n(x.id),
                               n(0), n(1), t(r->rows < 0 ? "0" : std::to_string(r->rows)), n(0), n(0), n(0),
                               b(false), b(false), t("p"), t(parted ? "I" : "i"),
                               n(static_cast<int64_t>(x.columns.size() + x.include.size())), n(0), b(false), b(false),
                               b(false), b(false), b(false), b(true), t("n"), b(false), n(0), n(0), n(0), null,
                               x.options.empty() ? null : t(options_text(x.options)), null});
        }
    }
    else if (name == "pg_attribute")
    {
        for (const auto& r : all_relations(cat))
        {
            for (const column_desc& c : r->columns)
            {
                const type_oid ty = c.type.oid;
                const int16_t len = type_len(ty);
                const type_info* i = info(ty);
                const char ident = c.ident == column_desc::identity::always      ? 'a'
                                   : c.ident == column_desc::identity::by_default ? 'd'
                                                                                  : 0;
                // A column of an array of a domain has the domain's array type.
                const domain_desc* dom = c.domain ? cat.domain(c.domain) : nullptr;
                const oid declared = !dom ? ty : dom->base.oid == ty ? dom->id : dom->array_id ? dom->array_id : ty;
                out.push_back({n(r->id), t(c.name), n(c.dropped ? 0 : declared), n(len), n(c.attnum),
                               n(c.domain ? -1 : c.type.typmod),
                               n(i && i->element ? 1 : 0), b(len > 0 && len <= 8), ch(type_align(ty)),
                               t(type_storage(ty)), ch(c.compression), b(c.not_null), b(attrdef_text(c) != nullptr),
                               b(c.missing_text.has_value()), ch(ident), ch(c.generated_sql ? 's' : 0), b(c.dropped),
                               b(true), n(0), n(c.collation ? c.collation : texty(ty) ? 100 : 0), null, null, null, null,
                               c.missing_text ? t("{" + *c.missing_text + "}") : null});
            }
            for (const index_desc& x : r->indexes)
                for (size_t k = 0; k < x.columns.size(); ++k)
                {
                    const column_desc* c = x.columns[k] > 0 ? &r->columns[static_cast<size_t>(x.columns[k] - 1)] : nullptr;
                    const type_oid ty = c ? c->type.oid : types::text;
                    out.push_back({n(x.id), t(c ? c->name : "expr"), n(ty), n(type_len(ty)),
                                   n(static_cast<int64_t>(k + 1)), n(c ? c->type.typmod : -1), n(0),
                                   b(type_len(ty) > 0 && type_len(ty) <= 8), ch(type_align(ty)), t("p"), ch(0), b(false),
                                   b(false), b(false), ch(0), ch(0), b(false), b(true), n(0), n(texty(ty) ? 100 : 0),
                                   null, null, null, null, null});
                }
        }
    }
    else if (name == "pg_type")
    {
        for (type_oid o = 1; o < 16384; ++o)
        {
            const type_info* i = info(o);
            if (!i)
                continue;
            // An extension's type is in the schema CREATE EXTENSION put it in, and absent where it did not run.
            oid ns = pg_catalog_namespace;
            if (const char* ext = extension_of_type(o))
            {
                const extension_desc* x = cat.extension(ext);
                if (!x)
                    continue;
                ns = x->schema;
            }
            const bool pseudo = i->cat == category::pseudo || o == 2287;
            const auto io = type_io_procs(o, false);
            out.push_back({n(o), t(std::string(i->name)), n(ns), n(10), n(i->length),
                           b(i->length > 0 && i->length <= 8),
                           t(pseudo ? "p" : i->cat != category::range ? "b" : is_multirange(o) ? "m" : "r"),
                           ch(pseudo ? 'P' : o == types::char_ ? 'Z' : static_cast<char>(i->cat)),
                           b(i->preferred), b(true), t(o == types::box || o == types::box_array ? ";" : ","), n(0), n(0),
                           n(o == types::point ? types::float8 : o == types::box ? types::point : i->element), n(i->array),
                           n(io[0]), n(io[1]),
                           n(io[2]), n(io[3]), n(0), n(0), n(0), ch(type_align(o)), t(type_storage(o)), b(false), n(0),
                           n(-1), n(0), n(texty(o) ? 100 : 0), null, null, null});
        }
        for (const enum_desc& e : cat.enums())
        {
            const auto io = type_io_procs(e.id, true), aio = type_io_procs(types::int4_array, false);
            const oid owner = role_oid(role_catalog(cat, cx.global.get()), e.owner);
            out.push_back({n(e.id), t(e.name), n(e.schema), n(owner), n(4), b(true), t("e"), t("E"), b(false), b(true),
                           t(","), n(0), n(0), n(0), n(e.array_id), n(io[0]), n(io[1]), n(io[2]), n(io[3]), n(0), n(0),
                           n(0), t("i"),
                           t("p"), b(false), n(0), n(-1), n(0), n(0), null, null, null});
            out.push_back({n(e.array_id), t("_" + e.name), n(e.schema), n(owner), n(-1), b(false), t("b"), t("A"),
                           b(false), b(true), t(","), n(0), n(0), n(e.id), n(0), n(aio[0]), n(aio[1]), n(aio[2]),
                           n(aio[3]), n(0), n(0), n(0), t("i"), t("x"), b(false), n(0), n(-1), n(0), n(0), null, null, null});
        }
        // A range type CREATE TYPE AS RANGE made: the range, its multirange, and the array of each.
        for (const range_desc& rg : cat.ranges())
        {
            const oid owner = role_oid(role_catalog(cat, cx.global.get()), rg.owner);
            const auto aio = type_io_procs(types::int4_array, false);
            const char al = type_align(rg.subtype.oid) == 'd' ? 'd' : 'i';
            const auto row = [&](oid id, const std::string& name, const char* kind, oid elem, oid array, bool multi) {
                const auto io = elem ? aio : type_io_procs(multi ? types::int4multirange : types::int4range, false);
                out.push_back({n(id), t(name), n(rg.schema), n(owner), n(-1), b(false), t(kind), t(elem ? "A" : "R"),
                               b(false), b(true), t(","), n(0), n(0), n(elem), n(array), n(io[0]), n(io[1]), n(io[2]),
                               n(io[3]), n(0), n(0), n(0), ch(al), t("x"), b(false), n(0), n(-1), n(0), n(0), null, null,
                               null});
            };
            row(rg.id, rg.name, "r", 0, rg.array_id, false);
            row(rg.multi_id, rg.multi_name, "m", 0, rg.multi_array_id, true);
            row(rg.array_id, "_" + rg.name, "b", rg.id, 0, false);
            row(rg.multi_array_id, "_" + rg.multi_name, "b", rg.multi_id, 0, true);
        }
        // A base type CREATE TYPE made, and its array; a shell is a pseudo-type that is not defined yet, as TypeShellMake.
        for (const base_type_desc& bt : cat.base_types())
        {
            const oid owner = role_oid(role_catalog(cat, cx.global.get()), bt.owner);
            const auto aio = type_io_procs(types::int4_array, false);
            const bool sh = bt.shell();
            const oid coll = bt.collatable ? 100 : 0;
            out.push_back({n(bt.id), t(bt.name), n(bt.schema), n(owner), n(sh ? 4 : bt.length), b(sh || bt.by_value),
                           t(sh ? "p" : "b"), ch(sh ? 'P' : bt.category), b(bt.preferred), b(!sh),
                           t(std::string(1, bt.delimiter)), n(0), n(0), n(bt.element), n(bt.array_id),
                           n(sh ? 2398 : bt.input), n(sh ? 2399 : bt.output), n(0), n(0), n(0), n(0), n(0),
                           ch(bt.align), ch(bt.storage), b(false), n(0), n(-1), n(0), n(coll), null,
                           bt.default_ ? t(*bt.default_) : null, null});
            if (bt.array_id)
                out.push_back({n(bt.array_id), t("_" + bt.name), n(bt.schema), n(owner), n(-1), b(false), t("b"), t("A"),
                               b(false), b(true), t(std::string(1, bt.delimiter)), n(0), n(0), n(bt.id), n(0), n(aio[0]),
                               n(aio[1]), n(aio[2]), n(aio[3]), n(0), n(0), n(0), ch(bt.align == 'd' ? 'd' : 'i'), t("x"),
                               b(false), n(0), n(-1), n(0), n(coll), null, null, null});
        }
        // A table's or view's row type, typtype c, and its array, which Prisma's introspection joins pg_class by.
        for (const auto& r : cat.relations())
        {
            if (!has_row_type(*r))
                continue;
            const auto aio = type_io_procs(types::int4_array, false);
            const oid row = row_type_of(*r), arr = row_array_of(*r);
            const oid owner = role_oid(role_catalog(cat, cx.global.get()), r->owner);
            out.push_back({n(row), t(r->name), n(r->schema), n(owner), n(-1), b(false), t("c"), t("C"), b(false), b(true),
                           t(","), n(r->id), n(0), n(0), n(arr), n(2290), n(2291), n(2402), n(2403), n(0), n(0), n(0),
                           t("d"), t("x"), b(false), n(0), n(-1), n(0), n(0), null, null, null});
            out.push_back({n(arr), t("_" + r->name), n(r->schema), n(owner), n(-1), b(false), t("b"), t("A"), b(false),
                           b(true), t(","), n(0), n(0), n(row), n(0), n(aio[0]), n(aio[1]), n(aio[2]), n(aio[3]), n(0),
                           n(0), n(0), t("d"), t("x"), b(false), n(0), n(-1), n(0), n(0), null, null, null});
        }
        // A domain is its base type's row with typtype d, its base, NOT NULL, default and collation.
        for (const domain_desc& d : cat.domains())
        {
            const type_info* bi = info(d.base.oid);
            if (!bi)
                continue;
            const auto io = type_io_procs(d.base.oid, false), aio = type_io_procs(types::int4_array, false);
            const oid coll = d.collation ? d.collation : texty(d.base.oid) ? 100 : 0;
            const oid owner = role_oid(role_catalog(cat, cx.global.get()), d.owner);
            out.push_back({n(d.id), t(d.name), n(d.schema), n(owner), n(bi->length), b(bi->length > 0 && bi->length <= 8),
                           t("d"), ch(static_cast<char>(bi->cat)), b(false), b(true), t(","), n(0), n(0), n(0),
                           n(d.array_id), n(io[0]), n(io[1]), n(io[2]), n(io[3]), n(0), n(0), n(0),
                           ch(type_align(d.base.oid)), t(type_storage(d.base.oid)), b(d.not_null),
                           n(d.base_domain && cat.domain(d.base_domain) ? cat.domain(d.base_domain)->array_id : d.base.oid),
                           n(d.base.typmod), n(0), n(coll), null, d.default_sql ? t(*d.default_sql) : null, null});
            out.push_back({n(d.array_id), t("_" + d.name), n(d.schema), n(owner), n(-1), b(false), t("b"), t("A"),
                           b(false), b(true), t(","), n(0), n(0), n(d.id), n(0), n(aio[0]), n(aio[1]), n(aio[2]),
                           n(aio[3]), n(0), n(0), n(0), t("i"), t("x"), b(false), n(0), n(-1), n(0), n(coll), null, null,
                           null});
        }
    }
    else if (name == "pg_index")
    {
        for (const auto& r : cat.relations())
            for (const index_desc& x : r->indexes)
            {
                std::vector<int16_t> key = x.columns;
                key.insert(key.end(), x.include.begin(), x.include.end());
                std::vector<int64_t> coll, cls, opt;
                for (size_t k = 0; k < key.size(); ++k)
                {
                    const column_desc* c = key[k] > 0 ? &r->columns[static_cast<size_t>(key[k] - 1)] : nullptr;
                    // The part's own COLLATE, else its column's collation.
                    const std::string& pc = k < x.collation.size() ? x.collation[k] : std::string();
                    int64_t own = c && texty(c->type.oid) ? (c->collation ? c->collation : 100) : 0;
                    if (const predefined_collation* p = pc.empty() ? nullptr : predefined_collation_named(pc))
                        own = p->id;
                    else if (!pc.empty())
                        for (const collation_desc& u : cat.collations())
                            if (u.name == pc)
                                own = u.id;
                    coll.push_back(own);
                    const std::string named = k < x.opclass.size() ? x.opclass[k] : std::string();
                    std::optional<type_oid> et;
                    if (!c && k < x.columns.size() && k < x.exprs.size() && cx.expr_type)
                        et = cx.expr_type(r, x.exprs[k]);
                    cls.push_back(k >= x.columns.size() ? 0
                                  : c                   ? opclass_of(cat, named, c->type.oid, x.am.empty() ? x.method : x.am)
                                  : et                  ? opclass_of(cat, named, *et, x.am.empty() ? x.method : x.am)
                                                        : 0);
                    const bool desc = k < x.desc.size() && x.desc[k];
                    opt.push_back(static_cast<int16_t>((desc ? 1 : 0) |
                                                       ((k < x.nulls_first.size() ? x.nulls_first[k] : desc) ? 2 : 0)));
                }
                bool deferrable = false, exclusion = false;
                for (const constraint_desc& c : r->constraints)
                    if (c.index == x.id)
                    {
                        deferrable = c.deferrable;
                        exclusion = c.k == constraint_desc::kind::exclusion;
                    }
                std::string exprs;
                for (const std::string& e : x.exprs)
                    if (!e.empty())
                        exprs += (exprs.empty() ? "" : ", ") + e;
                out.push_back({n(x.id), n(r->id), n(static_cast<int64_t>(key.size())),
                               n(static_cast<int64_t>(x.columns.size())), b(x.unique), b(x.nulls_not_distinct),
                               b(x.primary), b(exclusion), b(!deferrable), b(r->cluster_index == x.id), b(x.valid), b(false),
                               b(true), b(true),
                               b(r->replica_identity == 'i' && r->replica_index == x.id), array(key), array(coll), array(cls), array(opt),
                               exprs.empty() ? null : t(exprs), x.where_sql ? t(*x.where_sql) : null});
            }
    }
    else if (name == "pg_constraint")
    {
        for (const auto& r : cat.relations())
            for (const constraint_desc& c : r->constraints)
            {
                const char type = c.k == constraint_desc::kind::primary     ? 'p'
                                  : c.k == constraint_desc::kind::unique    ? 'u'
                                  : c.k == constraint_desc::kind::check     ? 'c'
                                  : c.k == constraint_desc::kind::foreign   ? 'f'
                                  : c.k == constraint_desc::kind::exclusion ? 'x'
                                                                            : 'n';
                const bool fk = c.k == constraint_desc::kind::foreign;
                // A partition's constraint its table's gives it: a foreign key's clone by its parent, a key's through its
                // attached index (conparentid), a CHECK or NOT NULL by its name; inherited, not its own.
                oid parent_con = c.parent;
                bool inherited = c.parent != 0;
                if (const relation_desc* up = r->partition_of && !c.parent ? cat.relation(r->partition_of) : nullptr)
                {
                    const index_desc* ix = nullptr;
                    for (const index_desc& x : r->indexes)
                        if (x.id == c.index && c.k != constraint_desc::kind::foreign)
                            ix = &x;
                    for (const constraint_desc& k : up->constraints)
                        if (ix && ix->parent && k.index == ix->parent)
                        {
                            parent_con = k.id;
                            inherited = true;
                        }
                        else if (!ix && k.k == c.k && k.name == c.name &&
                                 (c.k == constraint_desc::kind::check || c.k == constraint_desc::kind::not_null))
                            inherited = true;
                }
                out.push_back({n(c.id), t(c.name), n(r->schema), ch(type), b(c.deferrable), b(c.initially_deferred),
                               b(c.enforced), b(c.validated), n(r->id), n(0),
                               n(fk ? referenced_index(cat, c) : c.index), n(parent_con), n(fk ? c.ref_relation : 0),
                               fk ? ch(fk_char(c.on_update)) : t(" "), fk ? ch(fk_char(c.on_delete)) : t(" "),
                               fk ? t(c.match_full ? "f" : "s") : t(" "), b(!inherited), n(inherited ? 1 : 0),
                               b(c.k != constraint_desc::kind::check && c.k != constraint_desc::kind::not_null), b(false),
                               array(c.columns), fk ? array(c.ref_columns) : null, null, null, null,
                               c.set_columns.empty() ? null : array(c.set_columns),
                               c.exclude_ops.empty() ? null : array(c.exclude_ops),
                               c.check_sql ? t(*c.check_sql) : null});
            }
        // A domain's NOT NULL and CHECKs: contypid names it, conrelid is 0.
        for (const domain_desc& d : cat.domains())
        {
            if (d.not_null)
                out.push_back({n(d.not_null_id), t(d.not_null_name), n(d.schema), t("n"), b(false), b(false), b(true),
                               b(true), n(0), n(d.id), n(0), n(0), n(0), t(" "), t(" "), t(" "), b(true), n(0), b(false),
                               b(false), null, null, null, null, null, null, null, null});
            for (const domain_desc::check& k : d.checks)
                out.push_back({n(k.id), t(k.name), n(d.schema), t("c"), b(false), b(false), b(true), b(k.validated),
                               n(0), n(d.id), n(0), n(0), n(0), t(" "), t(" "), t(" "), b(true), n(0), b(false), b(false),
                               null, null, null, null, null, null, null, t(domain_check_text(k.sql))});
        }
    }
    else if (name == "pg_attrdef")
    {
        for (const auto& r : cat.relations())
            for (const column_desc& c : r->columns)
                if (const std::string* text = attrdef_text(c))
                    out.push_back({n(static_cast<int64_t>(r->id) * 1000 + c.attnum), n(r->id), n(c.attnum),
                                   t(*text)});
    }
    else if (name == "pg_description")
    {
        // classoid names the catalog that holds the object: pg_class, pg_constraint, pg_trigger, pg_proc, pg_type or
        // pg_namespace.
        std::map<oid, int64_t> class_of;
        for (const auto& r : cat.relations())
        {
            class_of[r->id] = 1259;
            for (const index_desc& x : r->indexes)
                class_of[x.id] = 1259;
            for (const constraint_desc& c : r->constraints)
                class_of[c.id] = 2606;
            for (const trigger_desc& t : r->triggers)
                class_of[t.id] = 2620;
        }
        for (const function_desc& f : cat.functions())
            class_of[f.id] = 1255;
        for (const enum_desc& e : cat.enums())
            class_of[e.id] = 1247;
        for (const domain_desc& d : cat.domains())
        {
            class_of[d.id] = 1247;
            for (const domain_desc::check& k : d.checks)
                class_of[k.id] = 2606;
        }
        for (const schema_desc& s : cat.schemas())
            class_of[s.id] = 2615;
        for (const extension_desc& x : cat.extensions())
            class_of[x.id] = 3079;
        for (const comment_desc& c : cat.comments())
            if (const auto k = class_of.find(c.object); k != class_of.end())
                out.push_back({n(c.object), n(k->second), n(c.sub), t(c.text)});
        const auto noted = [&](oid id) {
            return std::any_of(cat.comments().begin(), cat.comments().end(),
                               [&](const comment_desc& c) { return c.object == id && c.sub == 0; });
        };
        if (!noted(public_namespace) && cat.schema(public_namespace))
            out.push_back({n(public_namespace), n(2615), n(0), t("standard public schema")});
        // The languages' and the extensions' own, as their install scripts write them.
        for (const auto& [id, text] : {std::pair<oid, const char*>{12, "built-in functions"},
                                      {13, "dynamically-loaded C functions"}, {14, "SQL-language functions"},
                                      {plpgsql_language_oid, "PL/pgSQL procedural language"}})
            out.push_back({n(id), n(2612), n(0), t(text)});
        out.push_back({n(13677), n(3079), n(0), t("PL/pgSQL procedural language")});
        for (const extension_desc& x : cat.extensions())
            for (const builtin_extension& b : builtin_extensions)
                if (b.name == x.name && !noted(x.id))
                    out.push_back({n(x.id), n(3079), n(0), t(std::string(b.comment))});
    }
    else if (name == "pg_init_privs")
    {
        // The ACLs initdb writes, so pg_dump writes a GRANT or REVOKE only for what has changed since.
        for (const schema_desc& sc : cat.schemas())
            if (sc.id == public_namespace || sc.id == pg_catalog_namespace || sc.id == information_schema_namespace)
            {
                const std::vector<privilege_desc> init = default_acl(sc.id, acl::object::schema, sc.owner);
                const bool dbo = sc.id == public_namespace && sc.owner == bootstrap_role;
                out.push_back({n(sc.id), n(2615), n(0), t("i"), t(dbo ? public_acl(init) : acl_items_text(init))});
            }
    }
    else if (name == "pg_rewrite")
    {
        for (const auto& r : all_relations(cat))
            if (has_rule(*r))
                out.push_back({n(rule_oid(*r)), t("_RETURN"), n(r->id), t("1"), t("O"), b(true), t("<>"), null});
    }
    else if (name == "pg_depend")
    {
        // An extension's types are its members, so pg_dump leaves them to CREATE EXTENSION.
        for (type_oid o = 1; o < 16384; ++o)
            if (const char* ext = extension_of_type(o))
                if (const extension_desc* x = cat.extension(ext))
                    out.push_back({n(1247), n(o), n(0), n(3079), n(x->id), n(0), t("e")});
        // A view's _RETURN rule: internal to the view, and normal on each relation its query names.
        for (const auto& r : all_relations(cat))
            if (has_rule(*r))
            {
                out.push_back({n(2618), n(rule_oid(*r)), n(0), n(1259), n(r->id), n(0), t("i")});
                if (cx.view_refs)
                    for (const oid ref : cx.view_refs(r))
                        out.push_back({n(2618), n(rule_oid(*r)), n(0), n(1259), n(ref), n(0), t("n")});
            }
        for (const auto& r : cat.relations())
            if (r->sequence && r->sequence->owned_by_relation && r->sequence->owned_by_column > 0)
            {
                const relation_desc* tbl = cat.relation(r->sequence->owned_by_relation);
                const auto col = static_cast<size_t>(r->sequence->owned_by_column);
                const bool ident = tbl && col <= tbl->columns.size() &&
                                   tbl->columns[col - 1].ident != column_desc::identity::none;
                out.push_back({n(1259), n(r->id), n(0), n(1259), n(r->sequence->owned_by_relation),
                               n(r->sequence->owned_by_column), t(ident ? "i" : "a")});
            }
        // A partition's index and key on its table's (P) and on the partition (S): pg_dump puts the table's first.
        for (const auto& r : cat.relations())
        {
            const relation_desc* up = r->partition_of ? cat.relation(r->partition_of) : nullptr;
            if (!up)
                continue;
            for (const index_desc& x : r->indexes)
            {
                if (!x.parent)
                    continue;
                out.push_back({n(1259), n(x.id), n(0), n(1259), n(x.parent), n(0), t("P")});
                out.push_back({n(1259), n(x.id), n(0), n(1259), n(r->id), n(0), t("S")});
                for (const constraint_desc& c : r->constraints)
                    if (c.index == x.id && c.k != constraint_desc::kind::foreign)
                        for (const constraint_desc& k : up->constraints)
                            if (k.index == x.parent && k.k != constraint_desc::kind::foreign)
                            {
                                out.push_back({n(2606), n(c.id), n(0), n(2606), n(k.id), n(0), t("P")});
                                out.push_back({n(2606), n(c.id), n(0), n(1259), n(r->id), n(0), t("S")});
                            }
            }
        }
        // A DEFAULT on its column, and on the sequence its nextval names: pg_dump then sets a serial's default
        // after the sequence it makes after the table.
        for (const auto& r : cat.relations())
            for (const column_desc& c : r->columns)
            {
                const std::string* text = attrdef_text(c);
                if (!text)
                    continue;
                const int64_t def = static_cast<int64_t>(r->id) * 1000 + c.attnum;
                out.push_back({n(2604), n(def), n(0), n(1259), n(r->id), n(c.attnum), t("a")});
                if (const relation_desc* seq = nextval_target(cat, *r, *text, cx.search_path))
                    out.push_back({n(2604), n(def), n(0), n(1259), n(seq->id), n(0), t("n")});
            }
    }
    else if (name == "pg_opclass")
    {
        for (const opclass_row& o : btree_opclasses)
            out.push_back({n(o.id), n(403), t(o.name), n(pg_catalog_namespace), n(10), n(o.family), n(o.intype),
                           b(o.def), n(0)});
        for (const gin::opclass c : {gin::opclass::array_ops, gin::opclass::jsonb_ops, gin::opclass::jsonb_path_ops})
            out.push_back({n(gin::class_oid(c)), n(2742), t(gin::class_name(c)), n(pg_catalog_namespace), n(10),
                           n(c == gin::opclass::array_ops ? 2745 : c == gin::opclass::jsonb_ops ? 4036 : 4037),
                           n(c == gin::opclass::array_ops ? 2277 : 3802), b(gin::class_default(c)),
                           n(c == gin::opclass::array_ops ? 2283 : c == gin::opclass::jsonb_ops ? 25 : 23)});
        // GiST's: the geometric and range classes, btree_gist's beside them once it is created.
        for (const auto& g : gist_classes)
            out.push_back({n(g.id), n(783), t(g.name), n(pg_catalog_namespace), n(10), n(g.family), n(g.type), b(true),
                           n(g.key)});
        if (cat.extension("btree_gist"))
            for (const auto& [ty, id, name] : gist_scalar_classes())
                out.push_back({n(id), n(783), t(name), n(pg_catalog_namespace), n(10), n(id), n(ty), b(true), n(0)});
        // pgvector's, each in a family of its own name.
        if (cat.extension("vector"))
            for (const vec::class_entry& c : vec::catalog_classes())
                out.push_back({n(c.id), n(c.am), t(c.name), n(pg_catalog_namespace), n(10), n(c.id), n(c.type), b(c.def),
                               n(0)});
        // CREATE OPERATOR CLASS's, each in a family that has its OID.
        for (const opclass_desc& c : cat.opclasses())
            out.push_back({n(c.id), n(403), t(c.name), n(c.schema),
                           n(role_oid(role_catalog(cat, cx.global.get()), c.owner)), n(c.id), n(c.type), b(c.is_default),
                           n(0)});
    }
    else if (name == "pg_language")
    {
        out.push_back({n(12), t("internal"), n(10), b(false), b(false), n(0), n(0), n(2246), null});
        out.push_back({n(13), t("c"), n(10), b(false), b(false), n(0), n(0), n(2247), null});
        out.push_back({n(14), t("sql"), n(10), b(false), b(true), n(0), n(0), n(2248), null});
        out.push_back({n(plpgsql_language_oid), t("plpgsql"), n(10), b(true), b(true), n(13678), n(13679), n(13680), null});
        // Untrusted, as plpython3u: only a superuser makes a function in it.
        out.push_back({n(lua_language_oid), t("lua"), n(10), b(true), b(false), n(0), n(0), n(0), null});
        out.push_back({n(luau_language_oid), t("luau"), n(10), b(true), b(false), n(0), n(0), n(0), null});
    }
    else if (name == "pg_opfamily")
    {
        std::set<oid> seen;
        for (const opclass_row& o : btree_opclasses)
            if (seen.insert(o.family).second)
                out.push_back({n(o.family), n(403), t(o.name), n(pg_catalog_namespace), n(10)});
        for (const gin::opclass c : {gin::opclass::array_ops, gin::opclass::jsonb_ops, gin::opclass::jsonb_path_ops})
            out.push_back({n(c == gin::opclass::array_ops ? 2745 : c == gin::opclass::jsonb_ops ? 4036 : 4037), n(2742),
                           t(gin::class_name(c)), n(pg_catalog_namespace), n(10)});
        for (const auto& g : gist_classes)
            out.push_back({n(g.family), n(783), t(g.name), n(pg_catalog_namespace), n(10)});
        if (cat.extension("btree_gist"))
            for (const auto& [ty, id, name] : gist_scalar_classes())
                out.push_back({n(id), n(783), t(name), n(pg_catalog_namespace), n(10)});
        if (cat.extension("vector"))
            for (const vec::class_entry& c : vec::catalog_classes())
                out.push_back({n(c.id), n(c.am), t(c.name), n(pg_catalog_namespace), n(10)});
        for (const opclass_desc& c : cat.opclasses())
            out.push_back({n(c.id), n(403), t(c.family), n(c.schema),
                           n(role_oid(role_catalog(cat, cx.global.get()), c.owner))});
    }
    else if (name == "pg_am")
    {
        out.push_back({n(2), t("heap"), n(3), t("t")});
        out.push_back({n(403), t("btree"), n(330), t("i")});
        out.push_back({n(405), t("hash"), n(331), t("i")});
        out.push_back({n(2742), t("gin"), n(333), t("i")});
        out.push_back({n(783), t("gist"), n(332), t("i")});
        if (cat.extension("vector"))
        {
            out.push_back({n(vec::ivfflat_am), t("ivfflat"), n(0), t("i")});
            out.push_back({n(vec::hnsw_am), t("hnsw"), n(0), t("i")});
        }
    }
    else if (name == "pg_tablespace")
    {
        out.push_back({n(1663), t("pg_default"), n(10), null, null});
        out.push_back({n(1664), t("pg_global"), n(10), null, null});
    }
    else if (name == "pg_collation")
    {
        // initdb's rows, then CREATE COLLATION's.
        const auto opt = [&](std::string_view v) { return v.empty() ? null : t(std::string(v)); };
        for (const predefined_collation& p : predefined_collations())
        {
            const bool libc = p.provider == 'c';
            const bool utf8 = p.id == collations::pg_c_utf8 || p.id == collations::ucs_basic ||
                              p.id == collations::pg_unicode_fast;
            out.push_back({n(p.id), t(p.name), n(pg_catalog_namespace), n(10), t(std::string(1, p.provider)), b(true),
                           n(utf8 ? 6 : -1), libc ? t(p.name) : null, libc ? t(p.name) : null,
                           libc ? null : opt(p.locale), null, opt(p.version)});
        }
        for (const collation_desc& c : cat.collations())
        {
            const bool libc = c.provider == 'c';
            out.push_back({n(c.id), t(c.name), n(c.schema), n(role_oid(role_catalog(cat, cx.global.get()), c.owner)),
                           t(std::string(1, c.provider)), b(c.deterministic), n(-1),
                           libc ? t(c.locale) : null, libc ? t(c.locale) : null, libc ? null : t(c.locale),
                           opt(c.rules), opt(c.version)});
        }
    }
    else if (name == "pg_sequence")
    {
        for (const auto& r : cat.relations())
            if (r->sequence)
            {
                const sequence_desc& s = *r->sequence;
                out.push_back({n(r->id), n(s.type.oid), n(s.start), n(s.increment), n(s.max), n(s.min), n(s.cache),
                               b(s.cycle)});
            }
    }
    else if (name == "pg_sequences")
    {
        for (const auto& r : cat.relations())
            if (r->sequence)
            {
                const sequence_desc& s = *r->sequence;
                const std::optional<int64_t> last = cx.sequence_last ? cx.sequence_last(r->id) : std::nullopt;
                out.push_back({t(schema_name(cat, r->schema)), t(r->name), t(r->owner), n(s.type.oid), n(s.start),
                               n(s.min), n(s.max), n(s.increment), b(s.cycle), n(s.cache), last ? n(*last) : null});
            }
    }
    else if (name == "pg_database")
    {
        // socketley_global's rows; a session without the runtime's (a test's) has its own database alone.
        if (!cx.global)
            out.push_back({n(16384), t(db), n(10), n(6), t("c"), b(false), b(true), b(false), n(-1), n(0), n(1),
                           n(1663), t("C"), t("C"), null, null, null,
                           acl_text(cat, database_acl_oid, acl::object::database, bootstrap_role)});
        else
            for (const database_desc& d : cx.global->databases())
                if (!d.part_of)
                    out.push_back({n(d.id), t(d.name), n(role_oid(*cx.global, d.owner)), n(d.encoding), t("c"),
                                   b(d.is_template), b(d.allow_connections), b(false), n(d.connection_limit), n(0),
                                   n(1), n(1663), t(d.collate), t(d.ctype), null, null, null,
                                   acl_text(*cx.global, d.id, acl::object::database, d.owner)});
    }
    else if (name == "pg_db_role_setting")
    {
        // ALTER ROLE ... SET, for every database: what pg_dumpall writes back.
        for (const role_row& r : all_roles(cat, cx))
            if (!r.config.empty())
                out.push_back({n(0), n(r.id), t(text_array(r.config))});
    }
    else if (name == "pg_roles" || name == "pg_user" || name == "pg_authid")
    {
        // pg_authid holds the password verifiers: the binder lets only a superuser read it.
        if (name == "pg_authid" && !cx.who.superuser && !cx.superuser)
            return true;
        for (const role_row& r : all_roles(cat, cx))
        {
            const cell valid = r.valid_until ? t(*r.valid_until) : null;
            if (name == "pg_roles")
                out.push_back({t(r.name), b(r.super), b(r.inherit), b(r.createrole), b(r.createdb), b(r.login),
                               b(r.replication), n(r.conn), t("********"), valid, b(r.bypassrls),
                               r.config.empty() ? null : t(text_array(r.config)), n(r.id)});
            else if (name == "pg_user")
                out.push_back({t(r.name), n(r.id), b(r.createdb), b(r.super), b(r.replication), b(r.bypassrls),
                               t("********"), valid, r.config.empty() ? null : t(text_array(r.config))});
            else
                out.push_back({n(r.id), t(r.name), b(r.super), b(r.inherit), b(r.createrole), b(r.createdb),
                               b(r.login), b(r.replication), b(r.bypassrls), n(r.conn),
                               r.password.empty() ? null : t(r.password), valid});
        }
    }
    else if (name == "pg_auth_members")
    {
        const catalog_view& rc = role_catalog(cat, cx.global.get());
        for (const role_desc& r : rc.roles())
            for (const role_desc::member& m : r.members)
                out.push_back({n(static_cast<int64_t>(r.id) * 1000 + role_oid(rc, m.name) % 1000), n(r.id),
                               n(role_oid(rc, m.name)), n(role_oid(rc, m.grantor)), b(m.admin), b(m.inherit),
                               b(m.set)});
    }
    else if (name == "pg_settings")
    {
        // Every setting in name order: the session's value where it holds one, Postgres' boot value elsewhere. A
        // name with a dot is a placeholder, and is_superuser one SHOW ALL leaves out, so Postgres lists neither.
        std::vector<std::string_view> keys;
        for (const setting_meta& m : settings_meta)
            keys.push_back(m.key);
        if (cx.settings)
            for (const auto& [k, v] : *cx.settings)
                if (!setting_meta_of(k) && k.find('.') == std::string::npos && k != "is_superuser")
                    keys.push_back(k);
        std::sort(keys.begin(), keys.end());
        for (const std::string_view k : keys)
        {
            const setting_meta* m = setting_meta_of(k);
            const std::string* held = nullptr;
            if (cx.settings)
                if (const auto it = cx.settings->find(k); it != cx.settings->end())
                    held = &it->second;
            const std::string v = held ? *held : m && !m->boot_null() ? std::string(m->boot_val) : std::string();
            std::optional<std::string> boot_v;
            if (cx.boot_settings)
                if (const auto it = cx.boot_settings->find(k); it != cx.boot_settings->end())
                    boot_v = it->second;
            if (!boot_v && m && !m->boot_null())
                boot_v = std::string(m->boot_val);
            if (!boot_v && held)
                boot_v = v;
            if (!m)
            {
                out.push_back({t(std::string(k)), t(v), null, t("Customized Options"), t(""), null, t("user"),
                               t("string"), t("default"), null, null, null, boot_v ? t(*boot_v) : null, t(v), null,
                               null, b(false)});
                continue;
            }
            const auto opt = [&](std::string_view x) { return x.empty() ? null : t(std::string(x)); };
            std::vector<std::string> enums;
            for (size_t at = 0; !m->enumvals.empty() && at <= m->enumvals.size();)
            {
                const size_t comma = std::min(m->enumvals.find(',', at), m->enumvals.size());
                enums.emplace_back(m->enumvals.substr(at, comma - at));
                at = comma + 1;
            }
            out.push_back({t(std::string(m->name)), t(in_setting_unit(v, m->unit)), opt(m->unit),
                           t(std::string(m->category)), t(std::string(m->short_desc)), null,
                           t(std::string(m->context)), t(std::string(m->vartype)), t("default"), opt(m->min_val),
                           opt(m->max_val), enums.empty() ? null : t(text_array(enums)),
                           boot_v ? t(in_setting_unit(*boot_v, m->unit)) : null, t(in_setting_unit(v, m->unit)),
                           null, null, b(false)});
        }
    }
    else if (name == "pg_tables")
    {
        for (const auto& r : cat.relations())
            if (r->k == relation_desc::kind::table)
                out.push_back({t(schema_name(cat, r->schema)), t(r->name), t(r->owner), null, b(!r->indexes.empty()),
                               b(false), b(!r->triggers.empty()), b(r->row_security)});
    }
    else if (name == "pg_indexes")
    {
        for (const auto& r : cat.relations())
            for (const index_desc& x : r->indexes)
                out.push_back({t(schema_name(cat, r->schema)), t(r->name), t(x.name), null, t(index_def(cat, cx, r, x, false))});
    }
    else if (name == "pg_views")
    {
        for (const auto& r : cat.relations())
            if (r->k == relation_desc::kind::view)
                out.push_back({t(schema_name(cat, r->schema)), t(r->name), t(r->owner), t(r->view_sql)});
    }
    else if (name == "pg_matviews")
    {
        for (const auto& r : cat.relations())
            if (r->k == relation_desc::kind::materialized_view)
                out.push_back({t(schema_name(cat, r->schema)), t(r->name), t(r->owner), null, b(!r->indexes.empty()),
                               b(r->populated), t(r->view_sql)});
    }
    else if (name == "pg_stats")
    {
        // A column's figures show its values: only to whom may read the table, as Postgres' view filters them.
        const catalog_view& rc = role_catalog(cat, cx.global.get());
        const principal p = cx.who.roles.empty() ? principal_of(rc, cx.user, cx.superuser, cx.accounts.get()) : cx.who;
        const auto values = [](const std::vector<std::string>& v) { return v.empty() ? null : t(array_text(v)); };
        for (const auto& r : cat.relations())
        {
            const table_stats* st = cat.statistics(r->id);
            if (!st || !(p.superuser || (rights_of(cat, r->id, acl::object::table, r->owner, p) & acl::select)))
                continue;
            for (size_t i = 0; i < r->columns.size() && i < st->columns.size(); ++i)
            {
                const column_desc& c = r->columns[i];
                const table_stats::column& f = st->columns[i];
                if (c.dropped)
                    continue;
                std::vector<std::string> freqs;
                for (const double x : f.common_freq)
                    freqs.push_back(float4_text(static_cast<float>(x)));
                // The average width and the correlation are not gathered here: NULL, as for a column never analyzed.
                out.push_back({t(schema_name(cat, r->schema)), t(r->name), n(r->id), t(c.name), n(c.attnum), b(false),
                               t(float4_text(static_cast<float>(f.null_frac))), null,
                               t(float4_text(static_cast<float>(f.distinct))), values(f.common),
                               freqs.empty() ? null : t(array_text(freqs)), values(f.bounds), null, null,
                               null, null, null, null, null});
            }
        }
    }
    else if (name == "schemata")
    {
        for (const schema_desc& s : cat.schemas())
            out.push_back({t(db), t(s.name), t(s.owner), null, null, null, null});
    }
    else if (name == "tables")
    {
        for (const auto& r : cat.relations())
            if (r->k == relation_desc::kind::table || r->k == relation_desc::kind::view)
            {
                // A view takes INSERT when Postgres updates it by itself and one of its columns is a table's.
                std::vector<bool> cols;
                const bool insertable = r->k == relation_desc::kind::table ||
                                        (cx.view_updatable && cx.view_updatable(r, cols) &&
                                         std::ranges::find(cols, true) != cols.end());
                out.push_back({t(db), t(schema_name(cat, r->schema)), t(r->name),
                               t(r->k == relation_desc::kind::view ? "VIEW" : r->temporary ? "LOCAL TEMPORARY" : "BASE TABLE"),
                               null, null, null, null, null, t(insertable ? "YES" : "NO"), t("NO"), null});
            }
    }
    else if (name == "columns")
    {
        for (const auto& r : cat.relations())
        {
            if (r->k != relation_desc::kind::table && r->k != relation_desc::kind::view)
                continue;
            std::vector<bool> view_cols;
            if (r->k == relation_desc::kind::view && cx.view_updatable && !cx.view_updatable(r, view_cols))
                view_cols.clear();
            int64_t pos = 0;
            for (const column_desc& c : r->columns)
            {
                if (c.dropped)
                    continue;
                ++pos;
                const type_oid ty = c.type.oid;
                const bool chars = ty == types::varchar || ty == types::bpchar;
                const int32_t tm = c.type.typmod;
                cell len = chars && tm >= 4 ? n(tm - 4) : null;
                cell octets = texty(ty) ? n(chars && tm >= 4 ? (tm - 4) * 4 : 1073741824) : null;
                cell prec = null, radix = null, scale = null, dtprec = null;
                if (ty == types::int2 || ty == types::int4 || ty == types::int8)
                {
                    prec = n(ty == types::int2 ? 16 : ty == types::int4 ? 32 : 64);
                    radix = n(2);
                    scale = n(0);
                }
                else if (ty == types::float4 || ty == types::float8)
                {
                    prec = n(ty == types::float4 ? 24 : 53);
                    radix = n(2);
                }
                else if (ty == types::numeric)
                {
                    radix = n(10);
                    if (tm >= 4)
                    {
                        prec = n(((tm - 4) >> 16) & 0xffff);
                        scale = n((tm - 4) & 0xffff);
                    }
                }
                else if (ty == types::timestamp || ty == types::timestamptz || ty == types::time ||
                         ty == types::timetz || ty == types::date || ty == types::interval)
                    dtprec = n(ty == types::date ? 0 : tm >= 0 ? tm & 0xffff : 6);
                const bool identity = c.ident != column_desc::identity::none;
                // pg_get_expr(adbin, adrelid), as the view defines it, not the text as written.
                std::optional<std::string> def;
                if (c.default_sql && !identity)
                    def = cx.rule ? cx.rule(r, *c.default_sql, false, false) : std::nullopt;
                out.push_back({t(db), t(schema_name(cat, r->schema)), t(r->name), t(c.name), n(pos),
                               c.default_sql && !identity ? t(def ? *def : *c.default_sql) : null,
                               t(c.not_null ? "NO" : "YES"),
                               t(sql_type_name(c.type)), len, octets, prec, radix, scale, dtprec, null, null, t(db),
                               t("pg_catalog"), t(type_name(ty)), t(identity ? "YES" : "NO"),
                               identity ? t(c.ident == column_desc::identity::always ? "ALWAYS" : "BY DEFAULT") : null,
                               t(c.generated_sql ? "ALWAYS" : "NEVER"), c.generated_sql ? t(*c.generated_sql) : null,
                               t(r->k == relation_desc::kind::table || (pos <= static_cast<int64_t>(view_cols.size()) &&
                                                                         view_cols[static_cast<size_t>(pos - 1)])
                                     ? "YES"
                                     : "NO")});
            }
        }
    }
    else if (name == "table_constraints" || name == "key_column_usage")
    {
        for (const auto& r : cat.relations())
            for (const constraint_desc& c : r->constraints)
            {
                // The information schema leaves exclusion constraints out, as Postgres' views do.
                if (c.k == constraint_desc::kind::exclusion)
                    continue;
                const std::string sch = schema_name(cat, r->schema);
                if (name == "table_constraints")
                {
                    const char* type = c.k == constraint_desc::kind::primary   ? "PRIMARY KEY"
                                       : c.k == constraint_desc::kind::unique  ? "UNIQUE"
                                       : c.k == constraint_desc::kind::foreign ? "FOREIGN KEY"
                                                                               : "CHECK";
                    out.push_back({t(db), t(sch), t(c.name), t(db), t(sch), t(r->name), t(type),
                                   t(c.deferrable ? "YES" : "NO"), t(c.initially_deferred ? "YES" : "NO"),
                                   t(c.enforced ? "YES" : "NO"), c.k == constraint_desc::kind::unique ? t("YES") : null});
                    continue;
                }
                if (c.k == constraint_desc::kind::check || c.k == constraint_desc::kind::not_null)
                    continue;
                for (size_t k = 0; k < c.columns.size(); ++k)
                    out.push_back({t(db), t(sch), t(c.name), t(db), t(sch), t(r->name),
                                   t(r->columns[static_cast<size_t>(c.columns[k] - 1)].name),
                                   n(static_cast<int64_t>(k + 1)),
                                   c.k == constraint_desc::kind::foreign ? n(static_cast<int64_t>(k + 1)) : null});
            }
    }
    else if (name == "views")
    {
        for (const auto& r : cat.relations())
            if (r->k == relation_desc::kind::view)
            {
                // is_updatable wants UPDATE and DELETE, is_insertable_into INSERT, as pg_relation_is_updatable counts.
                std::vector<bool> cols;
                const bool auto_updatable = cx.view_updatable && cx.view_updatable(r, cols);
                const bool writable = auto_updatable && std::ranges::find(cols, true) != cols.end();
                const char* check = r->check_option == relation_desc::check::local      ? "LOCAL"
                                    : r->check_option == relation_desc::check::cascaded ? "CASCADED"
                                                                                        : "NONE";
                out.push_back({t(db), t(schema_name(cat, r->schema)), t(r->name), t(r->view_sql), t(check),
                               t(writable ? "YES" : "NO"), t(writable ? "YES" : "NO"), t("NO"), t("NO"), t("NO")});
            }
    }
    else if (name == "innodb_cmp" || name == "innodb_cmpmem")
    {
        // A row per compressed page size (innodb_cmpmem's of buffer pool 0), every count 0: no page is compressed here.
        for (const int64_t size : {1024, 2048, 4096, 8192, 16384})
            out.push_back({n(size), t("0"), t("0"), t("0"), t("0"), t("0")});
    }
    else if (name == "table_privileges")
    {
        // Each right of a table's or a view's ACL (its default while it has none) shown to whom granted it or holds
        // it, through membership, and PUBLIC's to all, as Postgres' view filters them.
        static constexpr std::pair<uint32_t, std::string_view> kinds[] = {
            {acl::insert, "INSERT"},   {acl::select, "SELECT"},         {acl::update, "UPDATE"},
            {acl::delete_, "DELETE"},  {acl::truncate, "TRUNCATE"},     {acl::references, "REFERENCES"},
            {acl::trigger, "TRIGGER"}};
        const catalog_view& rc = role_catalog(cat, cx.global.get());
        const principal p = cx.who.roles.empty() ? principal_of(rc, cx.user, cx.superuser, cx.accounts.get()) : cx.who;
        const auto uses = [&](std::string_view role) {
            return p.superuser || member_of(rc, p.user, role, true, p.user == cx.user ? cx.groups.get() : nullptr);
        };
        for (const auto& r : cat.relations())
        {
            if (r->k != relation_desc::kind::table && r->k != relation_desc::kind::view)
                continue;
            for (const privilege_desc& item : acl_of(cat, r->id, acl::object::table, r->owner))
            {
                if (!item.grantee.empty() && !uses(item.grantee) && !uses(item.grantor))
                    continue;
                // The owner's members may grant what it holds, as pg_has_role(grantee, owner, 'USAGE') says.
                const bool owns = !item.grantee.empty() && member_of(rc, item.grantee, r->owner, true);
                for (const auto& [bit, kind] : kinds)
                    if (item.rights & bit)
                        out.push_back({t(item.grantor), t(item.grantee.empty() ? "PUBLIC" : item.grantee), t(db),
                                       t(schema_name(cat, r->schema)), t(r->name), t(std::string(kind)),
                                       t(owns || (item.grant_options & bit) ? "YES" : "NO"),
                                       t(bit == acl::select ? "YES" : "NO")});
            }
        }
    }
    else if (name == "sequences")
    {
        for (const auto& r : cat.relations())
            if (r->sequence)
            {
                const sequence_desc& s = *r->sequence;
                out.push_back({t(db), t(schema_name(cat, r->schema)), t(r->name), t(sql_type_name(s.type)),
                               n(s.type.oid == types::int2 ? 16 : s.type.oid == types::int4 ? 32 : 64), n(2), n(0),
                               t(std::to_string(s.start)), t(std::to_string(s.min)), t(std::to_string(s.max)),
                               t(std::to_string(s.increment)), t(s.cycle ? "YES" : "NO")});
            }
    }
    else if (name == "pg_operator")
    {
        // The built-in operators as Postgres 19 lists them, each of its OID and function where it has the operator.
        std::set<uint32_t> seen;
        for (const operator_info& op : operators())
        {
            if (absent_type(cat, op.left) || absent_type(cat, op.right) || absent_type(cat, op.result))
                continue;
            const pg_operator_row* pg = pg_operator_of(op.name, op.left, op.right);
            if (!seen.insert(pg ? pg->oid : op.func).second)
                continue;
            if (pg)
                out.push_back({n(pg->oid), t(std::string(op.name)), n(pg_catalog_namespace), n(10), ch(pg->kind),
                               b(pg->merges), b(pg->hashes), n(op.left), n(op.right), n(op.result), n(pg->commutator),
                               n(pg->negator), n(pg->code), n(pg->restrict_), n(pg->join)});
            else
                out.push_back({n(op.func), t(std::string(op.name)), n(pg_catalog_namespace), n(10),
                               ch(op.left ? 'b' : 'l'), b(false), b(false), n(op.left), n(op.right), n(op.result), n(0),
                               n(0), n(op.func), n(0), n(0)});
        }
        // CREATE OPERATOR's, their estimators by the built-in's OID where it has one.
        const auto proc = [](const std::string& name) -> uint32_t {
            for (const func_info& f : functions())
                if (f.oid && f.name == name)
                    return f.oid;
            return 0;
        };
        for (const operator_desc& op : cat.operators())
        {
            const role_desc* owner = cat.role(op.owner);
            out.push_back({n(op.id), t(op.name), n(op.schema), n(owner ? owner->id : 10), ch(op.left ? 'b' : 'l'),
                           b(op.merges), b(op.hashes), n(op.left), n(op.right), n(op.result), n(op.commutator),
                           n(op.negator), n(op.function), n(proc(op.restrict_)), n(proc(op.join))});
        }
    }
    else if (name == "pg_cast")
    {
        // The casts pg_cast holds (not the I/O conversions Postgres makes without a row), with Postgres 19's OIDs.
        for (const cast_info& c : casts())
        {
            if (absent_type(cat, c.from) || absent_type(cat, c.to))
                continue;
            const pg_cast_row* pg = pg_cast_of(c.from, c.to);
            const char context = c.context == cast_context::implicit     ? 'i'
                                 : c.context == cast_context::assignment ? 'a'
                                                                         : 'e';
            const char method = c.how == cast_info::method::function ? 'f'
                                : c.how == cast_info::method::binary ? 'b'
                                                                      : 'i';
            // Postgres' method where it has the cast: how this one runs it (a widening done in place) is not shown.
            out.push_back({n(pg ? pg->oid : 0), n(c.from), n(c.to), n(pg ? pg->func : 0), ch(context),
                           ch(pg ? pg->method : method)});
        }
        for (const cast_desc& c : cat.casts())
            out.push_back({n(c.id), n(c.source), n(c.target), n(c.function), ch(c.context), ch(c.method)});
    }
    else if (name == "pg_proc")
    {
        // The built-ins with an OID, as pg_proc lists them in pg_catalog (pgjdbc's getFunctions, psql's \df).
        std::set<uint32_t> seen;
        for (const func_info& f : functions())
        {
            if (!f.oid || absent_type(cat, f.result) ||
                std::any_of(f.args.begin(), f.args.end(), [&](type_oid t) { return absent_type(cat, t); }) ||
                !seen.insert(f.oid).second)
                continue;
            std::string argtypes;
            const type_info* last = f.variadic && !f.args.empty() ? info(f.args.back()) : nullptr;
            // A variadic parameter of an element type is declared as its array, as VARIADIC text[] is.
            for (size_t i = 0; i < f.args.size(); ++i)
                argtypes += (argtypes.empty() ? "" : " ") +
                            std::to_string(i + 1 == f.args.size() && last && !last->element && last->array ? last->array : f.args[i]);
            cell all = null, modes = null, names = null;
            if (!f.out_columns.empty())
            {
                std::vector<int64_t> types(f.args.begin(), f.args.end());
                std::string m = "{";
                std::vector<std::string> nm(f.args.size());
                for (size_t i = 0; i < f.args.size(); ++i)
                    m += i ? ",i" : "i";
                for (const auto& [on, ot] : f.out_columns)
                {
                    types.push_back(ot);
                    m += m.size() > 1 ? ",o" : "o";
                    nm.emplace_back(on);
                }
                all = array(types);
                modes = t(m + "}");
                names = t(text_array(nm));
            }
            out.push_back({n(f.oid), t(std::string(f.name)), n(pg_catalog_namespace), n(10), n(12), n(1),
                           n(f.set_returning ? 1000 : 0),
                           n(last && last->element ? last->element : f.variadic ? f.args.back() : 0), n(0),
                           ch(f.agg ? 'a' : f.window ? 'w' : 'f'), b(false), b(false),
                           b(f.strict && !f.agg && !f.window),
                           b(f.set_returning),
                           ch(f.vol == volatility::immutable ? 'i' : f.vol == volatility::stable ? 's' : 'v'), ch('s'),
                           n(static_cast<int64_t>(f.args.size())), n(0), n(f.result), t(argtypes), all, modes, names,
                           null, null, t(std::string(f.name)), null, null, null, null});
        }
        // A user's functions, as CREATE FUNCTION made them.
        for (const function_desc& f : cat.functions())
        {
            std::string argtypes, defaults;
            std::vector<int64_t> all;
            std::vector<std::string> names;
            std::string modes = "{";
            bool named = false, outs = false;
            int64_t nargs = 0, ndefaults = 0;
            for (const function_desc::arg& a : f.args)
            {
                all.push_back(a.type.oid);
                names.push_back(a.name);
                named = named || !a.name.empty();
                outs = outs || (a.mode != 'i');
                modes += (modes.size() > 1 ? "," : "") + std::string(1, a.mode);
                if (a.mode == 'i' || a.mode == 'b' || a.mode == 'v')
                {
                    argtypes += (argtypes.empty() ? "" : " ") + std::to_string(a.type.oid);
                    ++nargs;
                    ndefaults += a.default_sql ? 1 : 0;
                }
            }
            out.push_back({n(f.id), t(f.name), n(f.schema), n(role_oid(role_catalog(cat, cx.global.get()), f.owner)),
                           n(f.language == "plpgsql" ? plpgsql_language_oid : f.language == "lua" ? lua_language_oid : f.language == "luau" ? luau_language_oid : 14), t(std::to_string(f.cost)), t(std::to_string(f.rows)),
                           n(0), n(0), ch(f.procedure ? 'p' : 'f'), b(f.security_definer), b(f.leakproof), b(f.strict),
                           b(f.returns_set), ch(f.volatility), ch(f.parallel), n(nargs), n(ndefaults), n(f.result.oid),
                           t(argtypes), outs ? array(all) : null, outs ? t(modes + "}") : null,
                           named ? t(text_array(names)) : null, null, null, t(sql_standard_body(f) ? std::string() : f.body), null, null,
                           f.config.empty() ? null : t(text_array(f.config)), null});
        }
    }
    else if (name == "pg_trigger")
    {
        for (const auto& r : cat.relations())
            for (const trigger_desc& tg : r->triggers)
            {
                std::string args;
                for (const std::string& a : tg.args)
                    args += a + "\\000";
                out.push_back({n(tg.id), n(r->id), n(0), t(tg.name), n(tg.function), n(tg.type), ch(tg.enabled), b(false),
                               n(0), n(0), n(0), b(false), b(false), n(static_cast<int64_t>(tg.args.size())),
                               array(tg.columns), t(args), tg.when_sql ? t(*tg.when_sql) : null, null, null});
            }
    }
    else if (name == "pg_policy" || name == "pg_policies")
    {
        const catalog_view& rc = role_catalog(cat, cx.global.get());
        for (const auto& r : cat.relations())
            for (const policy_desc& p : r->policies)
            {
                const cell qual = p.using_sql ? t(*p.using_sql) : null, check = p.check_sql ? t(*p.check_sql) : null;
                if (name == "pg_policy")
                {
                    std::vector<int64_t> roles;
                    for (const std::string& x : p.roles)
                        roles.push_back(role_oid(rc, x));
                    if (roles.empty())
                        roles.push_back(0);
                    out.push_back({n(p.id), t(p.name), n(r->id), ch(p.command), b(p.permissive), array(roles), qual, check});
                    continue;
                }
                const char* cmd = p.command == 'r' ? "SELECT" : p.command == 'a' ? "INSERT" : p.command == 'w' ? "UPDATE"
                                  : p.command == 'd' ? "DELETE" : "ALL";
                out.push_back({t(schema_name(cat, r->schema)), t(r->name), t(p.name),
                               t(p.permissive ? "PERMISSIVE" : "RESTRICTIVE"),
                               t(p.roles.empty() ? std::string("{public}") : text_array(p.roles)), t(cmd), qual, check});
            }
    }
    else if (name == "pg_inherits")
    {
        for (const auto& r : cat.relations())
        {
            if (r->partition_of)
                out.push_back({n(r->id), n(r->partition_of), n(1), b(false)});
            // A partition's index attached to its table's partitioned index.
            for (const index_desc& x : r->indexes)
                if (x.parent)
                    out.push_back({n(x.id), n(x.parent), n(1), b(false)});
        }
    }
    else if (name == "pg_partitioned_table")
    {
        for (const auto& r : cat.relations())
            if (r->k == relation_desc::kind::partitioned && r->partitioning)
            {
                std::vector<int16_t> attrs = r->partitioning->columns;
                std::vector<int64_t> cls, coll;
                oid def = 0;
                for (const relation_desc* p : cat.partitions(r->id))
                    if (p->bound.k == partition_bound::kind::default_)
                        def = p->id;
                size_t e = 0, i = 0;
                for (const int16_t a : attrs)
                {
                    const column_desc* c = a > 0 ? &r->columns[static_cast<size_t>(a - 1)] : nullptr;
                    const type_oid t = c ? c->type.oid
                                         : e < r->partitioning->expr_types.size() ? r->partitioning->expr_types[e++].oid : 0;
                    cls.push_back(t ? opclass_of(cat, std::string(), t, r->partitioning->strategy == 'h' ? "hash" : std::string())
                                    : 0);
                    const uint32_t k = i < r->partitioning->collations.size() ? r->partitioning->collations[i] : 0;
                    ++i;
                    coll.push_back(t && texty(t) ? (k ? k : 100) : 0);
                }
                out.push_back({n(r->id), ch(r->partitioning->strategy), n(static_cast<int64_t>(attrs.size())), n(def),
                               array(attrs), array(cls), array(coll), null});
            }
    }
    else if (name == "pg_range")
    {
        for (const range_shape* r : range_shapes())
            out.push_back({n(r->oid), n(r->subtype), n(r->multirange), n(r->collation),
                           n(opclass_of(cat, std::string(), r->subtype)), n(0), n(0), n(0), n(0), n(0),
                           n(r->canonical), n(r->subtype_diff)});
    }
    return true;
}

std::string constraint_definition(const catalog_view& cat, const relation_desc& r, const constraint_desc& c)
{
    return constraint_def(cat, r, c, {});
}

database_activity activity_of(std::string name, db_engine& e)
{
    database_activity a;
    a.name = std::move(name);
    a.xact_commit = e.xact_commit();
    a.xact_rollback = e.xact_rollback();
    if (const disk_store* s = e.store_if())
    {
        a.blks_read = s->pool().reads();
        a.blks_hit = s->pool().hits();
        a.checkpoints = s->checkpoints();
    }
    if (const lock_manager* l = e.locks_if())
        a.deadlocks = l->deadlocks();
    // As Postgres sums them: rows a scan returned and index entries read, rows fetched through an index.
    for (const auto& [tree, st] : e.rel_stats().tables)
    {
        a.tup_returned += st.seq_tup_read;
        a.tup_fetched += st.idx_tup_fetch;
        a.tup_inserted += st.n_tup_ins;
        a.tup_updated += st.n_tup_upd;
        a.tup_deleted += st.n_tup_del;
    }
    for (const auto& [tree, st] : e.rel_stats().indexes)
        a.tup_returned += st.idx_tup_read;
    return a;
}

void lock_rows_of(db_engine& e, oid id, const std::unordered_map<uint64_t, uint32_t>& pid_of,
                  std::vector<system_row>& out)
{
    const lock_manager* lm = e.locks_if();
    if (!lm || e.mirror())
        return;
    static constexpr const char* table_modes[] = {"AccessShareLock", "RowShareLock", "RowExclusiveLock",
                                                  "ShareUpdateExclusiveLock", "ShareLock", "ShareRowExclusiveLock",
                                                  "ExclusiveLock", "AccessExclusiveLock"};
    // A row lock in the mode Postgres takes its tuple lock in (tupleLockExtraInfo).
    static constexpr const char* row_modes[] = {"AccessShareLock", "RowShareLock", "ExclusiveLock",
                                                "AccessExclusiveLock"};
    static constexpr const char* advisory_modes[] = {"ShareLock", "ExclusiveLock"};
    const auto cat = e.catalog_now();
    for (const lock_manager::held_lock& l : lm->list())
    {
        const relation_desc* r = l.kind != lock_kind::advisory && cat ? cat->by_tree(l.tree) : nullptr;
        const auto who = pid_of.find(l.owner);
        const uint32_t pid = who == pid_of.end() ? 0 : who->second;
        const char* type = l.kind == lock_kind::row ? "tuple" : l.kind == lock_kind::table ? "relation" : "advisory";
        const char* mode = l.kind == lock_kind::row     ? (l.mode < 4 ? row_modes[l.mode] : "?")
                           : l.kind == lock_kind::table ? (l.mode < 8 ? table_modes[l.mode] : "?")
                                                        : (l.mode < 2 ? advisory_modes[l.mode] : "?");
        out.push_back({t(type), n(id), r ? n(r->id) : null, null, null, null, null, null, null, null,
                       t(std::to_string(pid) + "/" + std::to_string(l.owner)), pid ? n(pid) : null, t(mode),
                       b(l.granted), b(false), null});
    }
}

}   // namespace socketley::sql::db
