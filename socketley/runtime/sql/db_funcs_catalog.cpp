// The functions that read the catalog or the session -- psql's, pg_dump's and the drivers' (format_type,
// pg_get_indexdef, pg_table_is_visible, current_schemas, current_user ...): each asks the session through
// session_host::catalog_call, its arguments and answer in text form.
#include "db_funcs_registry.h"

namespace socketley::sql::db::fn
{

namespace
{

bool host_call(eval_context& cx, std::string_view name, type_oid result, A a, N n, datum& o, bool& on, db_error& e)
{
    if (!cx.host)
    {
        e = err("0A000", std::string(name) + "() needs a session");
        return false;
    }
    std::vector<std::optional<std::string>> args(a.size());
    for (size_t i = 0; i < a.size(); ++i)
        if (!n[i])
        {
            std::string s;
            to_text({i < cx.types.size() ? cx.types[i] : types::text, -1}, a[i], s, cx.tz);
            args[i] = std::move(s);
        }
    std::optional<std::string> out;
    if (!cx.host->catalog_call(name, args, out, e))
        return false;
    if (!out)
        return on = true, true;
    on = false;
    return from_text({result, -1}, *out, *cx.out, o, e, cx.tz);
}

#define CATALOG_FN(id, nm, res)                                                                                        \
    ROW_FN(id) { return host_call(cx, nm, res, a, n, o, on, e); }

using namespace types;
CATALOG_FN(f_current_schemas, "current_schemas", name_array)
CATALOG_FN(f_current_schema, "current_schema", name)
CATALOG_FN(f_current_database, "current_database", name)
CATALOG_FN(f_current_user, "current_user", name)
CATALOG_FN(f_session_user, "session_user", name)
CATALOG_FN(f_version, "version", text)
CATALOG_FN(f_backend_pid, "pg_backend_pid", int4)
CATALOG_FN(f_table_visible, "pg_table_is_visible", bool_)
CATALOG_FN(f_type_visible, "pg_type_is_visible", bool_)
CATALOG_FN(f_format_type, "format_type", text)
CATALOG_FN(f_get_expr, "pg_get_expr", text)
CATALOG_FN(f_get_indexdef, "pg_get_indexdef", text)
CATALOG_FN(f_get_constraintdef, "pg_get_constraintdef", text)
CATALOG_FN(f_get_userbyid, "pg_get_userbyid", name)
CATALOG_FN(f_obj_description, "obj_description", text)
CATALOG_FN(f_col_description, "col_description", text)
CATALOG_FN(f_get_viewdef, "pg_get_viewdef", text)
CATALOG_FN(f_has_privilege, "has_privilege", bool_)
CATALOG_FN(f_encoding_to_char, "pg_encoding_to_char", name)
CATALOG_FN(f_get_serial_sequence, "pg_get_serial_sequence", text)
CATALOG_FN(f_relation_size, "pg_relation_size", int8)
CATALOG_FN(f_my_temp_schema, "pg_my_temp_schema", oid)
CATALOG_FN(f_other_temp_schema, "pg_is_other_temp_schema", bool_)

}   // namespace

void register_catalog(registry& g)
{
    constexpr auto S = volatility::stable;
    add_fn(g, "current_schemas", {bool_}, name_array, f_current_schemas, true, S);
    for (const char* f : {"current_schema", "current_catalog"})
        add_fn(g, f, {}, name, f == std::string_view("current_schema") ? f_current_schema : f_current_database, true, S);
    add_fn(g, "current_database", {}, name, f_current_database, true, S);
    for (const char* f : {"current_user", "current_role", "user"})
        add_fn(g, f, {}, name, f_current_user, true, S);
    for (const char* f : {"session_user", "system_user"})
        add_fn(g, f, {}, name, f_session_user, true, S);
    add_fn(g, "version", {}, text, f_version, true, S);
    add_fn(g, "pg_backend_pid", {}, int4, f_backend_pid, true, S);
    add_fn(g, "pg_my_temp_schema", {}, oid, f_my_temp_schema, true, S);
    add_fn(g, "pg_is_other_temp_schema", {oid}, bool_, f_other_temp_schema, true, S);
    add_fn(g, "pg_table_is_visible", {oid}, bool_, f_table_visible, true, S);
    add_fn(g, "pg_type_is_visible", {oid}, bool_, f_type_visible, true, S);
    add_fn(g, "format_type", {oid, int4}, text, f_format_type, false, S);
    add_fn(g, "pg_get_expr", {text, oid}, text, f_get_expr, true, S);
    add_fn(g, "pg_get_expr", {text, oid, bool_}, text, f_get_expr, true, S);
    add_fn(g, "pg_get_indexdef", {oid}, text, f_get_indexdef, true, S);
    add_fn(g, "pg_get_indexdef", {oid, int4, bool_}, text, f_get_indexdef, true, S);
    add_fn(g, "pg_get_constraintdef", {oid}, text, f_get_constraintdef, true, S);
    add_fn(g, "pg_get_constraintdef", {oid, bool_}, text, f_get_constraintdef, true, S);
    add_fn(g, "pg_get_userbyid", {oid}, name, f_get_userbyid, true, S);
    add_fn(g, "obj_description", {oid}, text, f_obj_description, true, S);
    add_fn(g, "obj_description", {oid, name}, text, f_obj_description, true, S);
    add_fn(g, "shobj_description", {oid, name}, text, f_obj_description, true, S);
    add_fn(g, "col_description", {oid, int4}, text, f_col_description, true, S);
    add_fn(g, "pg_get_viewdef", {oid}, text, f_get_viewdef, true, S);
    add_fn(g, "pg_get_viewdef", {oid, bool_}, text, f_get_viewdef, true, S);
    // Every privilege test holds: the binder checks the rights where they matter.
    for (const char* f : {"has_table_privilege", "has_schema_privilege", "has_database_privilege",
                          "has_sequence_privilege", "has_column_privilege", "has_function_privilege"})
    {
        add_fn(g, f, {text, text}, bool_, f_has_privilege, true, S);
        add_fn(g, f, {oid, text}, bool_, f_has_privilege, true, S);
        add_fn(g, f, {name, text, text}, bool_, f_has_privilege, true, S);
        add_fn(g, f, {name, oid, text}, bool_, f_has_privilege, true, S);
    }
    add_fn(g, "pg_encoding_to_char", {int4}, name, f_encoding_to_char, true, S);
    add_fn(g, "pg_get_serial_sequence", {text, text}, text, f_get_serial_sequence, true, S);
    for (const char* f : {"pg_relation_size", "pg_total_relation_size", "pg_table_size", "pg_indexes_size"})
        add_fn(g, f, {regclass}, int8, f_relation_size, true, volatility::volatile_);
}

}   // namespace socketley::sql::db::fn
