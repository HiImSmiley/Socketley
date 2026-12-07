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

// A function that answers void: the session acts, the value is the empty one Postgres' void shows.
#define CATALOG_VOID_FN(id, nm)                                                                                        \
    ROW_FN(id)                                                                                                         \
    {                                                                                                                  \
        if (!host_call(cx, nm, types::text, a, n, o, on, e))                                                           \
            return false;                                                                                              \
        o = datum{};                                                                                                   \
        on = false;                                                                                                    \
        return true;                                                                                                   \
    }

// A reg type to text: the name its out function gives, as the session knows it.
template <type_oid FROM>
ROW_FN(reg_to_text)
{
    if (!cx.host)
    {
        e = err("0A000", "this cast needs a session");
        return false;
    }
    std::vector<std::optional<std::string>> args(1);
    std::string s;
    to_text({FROM, -1}, a[0], s, cx.tz);
    args[0] = std::move(s);
    (void)n;
    std::optional<std::string> out;
    if (!cx.host->catalog_call(reg_out_function(FROM), args, out, e))
        return false;
    on = false;
    return from_text({types::text, -1}, out ? *out : *args[0], *cx.out, o, e, cx.tz);
}

using namespace types;
// The counters are written as they change and read as they are: nothing waits to be flushed or kept in a snapshot.
ROW_FN(f_stat_nothing)
{
    UNUSED_ROW;
    o = datum{};
    return true;
}
CATALOG_VOID_FN(f_stat_reset, "pg_stat_reset")
CATALOG_VOID_FN(f_stat_reset_table, "pg_stat_reset_single_table_counters")
CATALOG_FN(f_current_schemas, "current_schemas", name_array)
CATALOG_FN(f_current_schema, "current_schema", name)
CATALOG_FN(f_current_database, "current_database", name)
CATALOG_FN(f_current_user, "current_user", name)
CATALOG_FN(f_session_user, "session_user", name)
CATALOG_FN(f_version, "version", text)
CATALOG_FN(f_backend_pid, "pg_backend_pid", int4)
CATALOG_FN(f_cancel_backend, "pg_cancel_backend", bool_)
CATALOG_FN(f_terminate_backend, "pg_terminate_backend", bool_)
CATALOG_FN(f_table_visible, "pg_table_is_visible", bool_)
CATALOG_FN(f_is_in_recovery, "pg_is_in_recovery", bool_)
CATALOG_FN(f_current_wal_lsn, "pg_current_wal_lsn", pg_lsn)
CATALOG_FN(f_stat_reset_replication_slot, "pg_stat_reset_replication_slot", void_)
CATALOG_FN(f_current_wal_insert_lsn, "pg_current_wal_insert_lsn", pg_lsn)
CATALOG_FN(f_current_wal_flush_lsn, "pg_current_wal_flush_lsn", pg_lsn)
CATALOG_FN(f_last_wal_receive_lsn, "pg_last_wal_receive_lsn", pg_lsn)
CATALOG_FN(f_last_wal_replay_lsn, "pg_last_wal_replay_lsn", pg_lsn)
CATALOG_FN(f_last_xact_replay_timestamp, "pg_last_xact_replay_timestamp", timestamptz)
CATALOG_FN(f_acldefault, "acldefault", aclitem_array)
CATALOG_FN(f_type_visible, "pg_type_is_visible", bool_)
CATALOG_FN(f_function_visible, "pg_function_is_visible", bool_)
CATALOG_FN(f_collation_visible, "pg_collation_is_visible", bool_)
CATALOG_FN(f_operator_visible, "pg_operator_is_visible", bool_)
CATALOG_FN(f_opclass_visible, "pg_opclass_is_visible", bool_)
CATALOG_FN(f_opfamily_visible, "pg_opfamily_is_visible", bool_)
CATALOG_FN(f_conversion_visible, "pg_conversion_is_visible", bool_)
CATALOG_FN(f_statistics_obj_visible, "pg_statistics_obj_is_visible", bool_)
CATALOG_FN(f_ts_config_visible, "pg_ts_config_is_visible", bool_)
CATALOG_FN(f_ts_dict_visible, "pg_ts_dict_is_visible", bool_)
CATALOG_FN(f_ts_parser_visible, "pg_ts_parser_is_visible", bool_)
CATALOG_FN(f_ts_template_visible, "pg_ts_template_is_visible", bool_)
CATALOG_FN(f_tablespace_location, "pg_tablespace_location", text)
CATALOG_FN(f_char_to_encoding, "pg_char_to_encoding", int4)
CATALOG_FN(f_database_encoding, "getdatabaseencoding", name)
CATALOG_FN(f_describe_object, "pg_describe_object", text)
CATALOG_FN(f_format_type, "format_type", text)
CATALOG_FN(f_to_regtype, "to_regtype", regtype)
CATALOG_FN(f_to_regclass, "to_regclass", regclass)
CATALOG_FN(f_text_regclass, "text_regclass", regclass)

CATALOG_FN(f_partkeydef, "pg_get_partkeydef", text)
CATALOG_FN(f_partition_root, "pg_partition_root", regclass)
CATALOG_FN(f_partition_constraintdef, "pg_get_partition_constraintdef", text)
CATALOG_FN(f_satisfies_hash, "satisfies_hash_partition", bool_)
CATALOG_FN(f_to_regnamespace, "to_regnamespace", oid)
CATALOG_FN(f_to_regrole, "to_regrole", regrole)
CATALOG_FN(f_to_regdatabase, "to_regdatabase", regdatabase)
CATALOG_FN(f_get_expr, "pg_get_expr", text)
CATALOG_FN(f_replica_identity_index, "pg_get_replica_identity_index", regclass)
CATALOG_FN(f_get_indexdef, "pg_get_indexdef", text)
CATALOG_FN(f_get_constraintdef, "pg_get_constraintdef", text)
CATALOG_FN(f_get_userbyid, "pg_get_userbyid", name)
CATALOG_FN(f_obj_description, "obj_description", text)
CATALOG_FN(f_col_description, "col_description", text)
CATALOG_FN(f_get_viewdef, "pg_get_viewdef", text)
CATALOG_FN(f_get_viewdef_t, "pg_get_viewdef#t", text)
CATALOG_FN(f_get_ruledef, "pg_get_ruledef", text)
CATALOG_FN(f_relation_is_updatable, "pg_relation_is_updatable", int4)
CATALOG_FN(f_column_is_updatable, "pg_column_is_updatable", bool_)
CATALOG_FN(f_get_functiondef, "pg_get_functiondef", text)
CATALOG_FN(f_get_function_arguments, "pg_get_function_arguments", text)
CATALOG_FN(f_get_function_identity_arguments, "pg_get_function_identity_arguments", text)
CATALOG_FN(f_get_function_result, "pg_get_function_result", text)
CATALOG_FN(f_get_triggerdef, "pg_get_triggerdef", text)
CATALOG_FN(f_get_function_sqlbody, "pg_get_function_sqlbody", text)
CATALOG_FN(f_has_table_tt, "has_table_privilege#tt", bool_)
CATALOG_FN(f_has_table_ot, "has_table_privilege#ot", bool_)
CATALOG_FN(f_has_table_ntt, "has_table_privilege#ntt", bool_)
CATALOG_FN(f_has_table_not, "has_table_privilege#not", bool_)
CATALOG_FN(f_has_table_ott, "has_table_privilege#ott", bool_)
CATALOG_FN(f_has_table_oot, "has_table_privilege#oot", bool_)
CATALOG_FN(f_has_schema_tt, "has_schema_privilege#tt", bool_)
CATALOG_FN(f_has_schema_ot, "has_schema_privilege#ot", bool_)
CATALOG_FN(f_has_schema_ntt, "has_schema_privilege#ntt", bool_)
CATALOG_FN(f_has_schema_not, "has_schema_privilege#not", bool_)
CATALOG_FN(f_has_schema_ott, "has_schema_privilege#ott", bool_)
CATALOG_FN(f_has_schema_oot, "has_schema_privilege#oot", bool_)
CATALOG_FN(f_has_database_tt, "has_database_privilege#tt", bool_)
CATALOG_FN(f_has_database_ot, "has_database_privilege#ot", bool_)
CATALOG_FN(f_has_database_ntt, "has_database_privilege#ntt", bool_)
CATALOG_FN(f_has_database_not, "has_database_privilege#not", bool_)
CATALOG_FN(f_has_database_ott, "has_database_privilege#ott", bool_)
CATALOG_FN(f_has_database_oot, "has_database_privilege#oot", bool_)
CATALOG_FN(f_has_sequence_tt, "has_sequence_privilege#tt", bool_)
CATALOG_FN(f_has_sequence_ot, "has_sequence_privilege#ot", bool_)
CATALOG_FN(f_has_sequence_ntt, "has_sequence_privilege#ntt", bool_)
CATALOG_FN(f_has_sequence_not, "has_sequence_privilege#not", bool_)
CATALOG_FN(f_has_sequence_ott, "has_sequence_privilege#ott", bool_)
CATALOG_FN(f_has_sequence_oot, "has_sequence_privilege#oot", bool_)
CATALOG_FN(f_has_function_tt, "has_function_privilege#tt", bool_)
CATALOG_FN(f_has_function_ot, "has_function_privilege#ot", bool_)
CATALOG_FN(f_has_function_ntt, "has_function_privilege#ntt", bool_)
CATALOG_FN(f_has_function_not, "has_function_privilege#not", bool_)
CATALOG_FN(f_has_function_ott, "has_function_privilege#ott", bool_)
CATALOG_FN(f_has_function_oot, "has_function_privilege#oot", bool_)
CATALOG_FN(f_has_column_ttt, "has_column_privilege#ttt", bool_)
CATALOG_FN(f_has_column_ott, "has_column_privilege#ott", bool_)
CATALOG_FN(f_has_column_t2t, "has_column_privilege#t2t", bool_)
CATALOG_FN(f_has_column_o2t, "has_column_privilege#o2t", bool_)
CATALOG_FN(f_has_column_nttt, "has_column_privilege#nttt", bool_)
CATALOG_FN(f_has_column_nott, "has_column_privilege#nott", bool_)
CATALOG_FN(f_has_column_ottt, "has_column_privilege#ottt", bool_)
CATALOG_FN(f_has_column_oott, "has_column_privilege#oott", bool_)
CATALOG_FN(f_has_role_nt, "pg_has_role#nt", bool_)
CATALOG_FN(f_has_role_ot, "pg_has_role#ot", bool_)
CATALOG_FN(f_has_role_nnt, "pg_has_role#nnt", bool_)
CATALOG_FN(f_has_role_not, "pg_has_role#not", bool_)
CATALOG_FN(f_has_role_ont, "pg_has_role#ont", bool_)
CATALOG_FN(f_has_role_oot, "pg_has_role#oot", bool_)
CATALOG_FN(f_encoding_to_char, "pg_encoding_to_char", name)
CATALOG_FN(f_get_serial_sequence, "pg_get_serial_sequence", text)
CATALOG_FN(f_database_size_name, "pg_database_size", int8)
CATALOG_FN(f_database_size_oid, "pg_database_size_oid", int8)
CATALOG_FN(f_my_temp_schema, "pg_my_temp_schema", oid)
CATALOG_FN(f_other_temp_schema, "pg_is_other_temp_schema", bool_)

// pg_relation_size and its kin, F the form relation_bytes takes, from the pages the trees hold now.
template <int F>
ROW_FN(f_relation_bytes)
{
    UNUSED_ROW;
    if (!cx.host)
    {
        e = db_error{"0A000", "relation sizes need a session"};
        return false;
    }
    uint64_t bytes = 0;
    const auto r = cx.host->relation_bytes(static_cast<uint32_t>(a[0].i32), F, bytes, e, cx.ready);
    if (r == session_host::answer::wait)
    {
        e = db_error{"!wait", ""};
        return false;
    }
    on = false;
    o.i64 = static_cast<int64_t>(bytes);
    return r == session_host::answer::ok;
}

ROW_FN(f_get_expr_none)
{
    UNUSED_ROW;
    on = true;
    o = {};
    return true;
}

// Postgres' is_publishable_class: a user's table, as every table here is a plain one.
ROW_FN(f_publishable)
{
    UNUSED_ROW;
    o.b = a[0].i32 >= 16384;
    return true;
}

// pg_size_pretty: bytes, then kB to PB, each unit up to 20 kB less one of it, halves rounded away from zero.
ROW_FN(size_pretty_fn)
{
    UNUSED_ROW;
    static constexpr struct
    {
        const char* name;
        int64_t limit;
        bool round;
        int bits;
    } units[] = {{"bytes", 10 * 1024, false, 0}, {"kB", 20 * 1024 - 1, true, 10}, {"MB", 20 * 1024 - 1, true, 20},
                 {"GB", 20 * 1024 - 1, true, 30}, {"TB", 20 * 1024 - 1, true, 40}, {"PB", 20 * 1024 - 1, true, 50}};
    int64_t size = a[0].i64;
    constexpr size_t n_units = sizeof units / sizeof units[0];
    for (size_t i = 0; i < n_units; ++i)
    {
        const uint64_t abs_size = size < 0 ? 0 - static_cast<uint64_t>(size) : static_cast<uint64_t>(size);
        if (i + 1 == n_units || abs_size < static_cast<uint64_t>(units[i].limit))
        {
            if (units[i].round)
                size = (size + (size < 0 ? -1 : 1)) / 2;
            o = bytes_out(cx, std::to_string(size) + " " + units[i].name);
            return true;
        }
        size /= int64_t{1} << (units[i + 1].bits - units[i].bits - (units[i + 1].round ? 1 : 0) + (units[i].round ? 1 : 0));
    }
    return true;
}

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
    add_fn(g, "pg_is_in_recovery", {}, bool_, f_is_in_recovery, true, volatility::volatile_);
    add_fn(g, "pg_current_wal_lsn", {}, pg_lsn, f_current_wal_lsn, true, volatility::volatile_);
    // NULL resets every slot's counts.
    add_fn(g, "pg_stat_reset_replication_slot", {text}, void_, f_stat_reset_replication_slot, false, volatility::volatile_);
    add_fn(g, "pg_current_wal_insert_lsn", {}, pg_lsn, f_current_wal_insert_lsn, true, volatility::volatile_);
    add_fn(g, "pg_current_wal_flush_lsn", {}, pg_lsn, f_current_wal_flush_lsn, true, volatility::volatile_);
    add_fn(g, "pg_last_wal_receive_lsn", {}, pg_lsn, f_last_wal_receive_lsn, true, volatility::volatile_);
    add_fn(g, "pg_last_wal_replay_lsn", {}, pg_lsn, f_last_wal_replay_lsn, true, volatility::volatile_);
    add_fn(g, "pg_last_xact_replay_timestamp", {}, timestamptz, f_last_xact_replay_timestamp, true, volatility::volatile_);
    add_srf(g, "pg_ls_waldir", {}, record);
    {
        auto& f = const_cast<func_info&>(*g.by_name["pg_ls_waldir"].back());
        f.vol = volatility::volatile_;
        f.out_columns = {{"name", text}, {"size", int8}, {"modification", timestamptz}};
    }
    add_fn(g, "acldefault", {char_, oid}, aclitem_array, f_acldefault, true, volatility::immutable);
    add_srf(g, "aclexplode", {aclitem_array}, record);
    const_cast<func_info&>(*g.by_name["aclexplode"].back()).out_columns = {
        {"grantor", oid}, {"grantee", oid}, {"privilege_type", text}, {"is_grantable", bool_}};
    add_srf(g, "pg_options_to_table", {text_array}, record);
    const_cast<func_info&>(*g.by_name["pg_options_to_table"].back()).out_columns = {{"option_name", text},
                                                                                    {"option_value", text}};
    add_srf(g, "pg_get_keywords", {}, record);
    const_cast<func_info&>(*g.by_name["pg_get_keywords"].back()).out_columns = {
        {"word", text}, {"catcode", char_}, {"barelabel", bool_}, {"catdesc", text}, {"baredesc", text}};
    add_srf(g, "pg_get_publication_tables", {text}, record);
    {
        auto& f = const_cast<func_info&>(*g.by_name["pg_get_publication_tables"].back());
        f.variadic = true;
        f.vol = volatility::stable;
        f.out_columns = {{"pubid", types::oid}, {"relid", types::oid}, {"attrs", types::int2vector}, {"qual", types::text}};
    }
    // Postgres 19's, which its tablesync calls: the rows of one table, a publication that is none passed over.
    add_srf(g, "pg_get_publication_tables", {text_array, types::oid}, record);
    {
        auto& f = const_cast<func_info&>(*g.by_name["pg_get_publication_tables"].back());
        f.vol = volatility::stable;
        f.out_columns = {{"pubid", types::oid}, {"relid", types::oid}, {"attrs", types::int2vector}, {"qual", types::text}};
    }
    add_srf(g, "pg_get_publication_sequences", {text}, record);
    {
        auto& f = const_cast<func_info&>(*g.by_name["pg_get_publication_sequences"].back());
        f.vol = volatility::stable;
        f.out_columns = {{"relid", types::oid}};
    }
    add_srf(g, "pg_get_sequence_data", {regclass}, record);
    const_cast<func_info&>(*g.by_name["pg_get_sequence_data"].back()).out_columns = {
        {"last_value", int8}, {"is_called", bool_}, {"page_lsn", types::pg_lsn}};
    add_fn(g, "pg_stat_force_next_flush", {}, void_, f_stat_nothing, false, volatility::volatile_);
    add_fn(g, "pg_stat_clear_snapshot", {}, void_, f_stat_nothing, false, volatility::volatile_);
    add_fn(g, "pg_stat_reset", {}, void_, f_stat_reset, false, volatility::volatile_);
    add_fn(g, "pg_stat_reset_single_table_counters", {oid}, void_, f_stat_reset_table, true, volatility::volatile_);
    add_fn(g, "pg_cancel_backend", {int4}, bool_, f_cancel_backend, true, volatility::volatile_);
    add_fn(g, "pg_terminate_backend", {int4}, bool_, f_terminate_backend, true, volatility::volatile_);
    add_fn(g, "pg_terminate_backend", {int4, int8}, bool_, f_terminate_backend, true, volatility::volatile_);
    add_fn(g, "pg_my_temp_schema", {}, oid, f_my_temp_schema, true, S);
    add_fn(g, "pg_is_other_temp_schema", {oid}, bool_, f_other_temp_schema, true, S);
    add_fn(g, "pg_table_is_visible", {oid}, bool_, f_table_visible, true, S);
    add_fn(g, "pg_relation_is_updatable", {oid, bool_}, int4, f_relation_is_updatable, true, S);
    add_fn(g, "pg_column_is_updatable", {oid, int2, bool_}, bool_, f_column_is_updatable, true, S);
    add_fn(g, "pg_type_is_visible", {oid}, bool_, f_type_visible, true, S);
    add_fn(g, "pg_function_is_visible", {oid}, bool_, f_function_visible, true, S);
    add_fn(g, "pg_collation_is_visible", {oid}, bool_, f_collation_visible, true, S);
    add_fn(g, "pg_operator_is_visible", {oid}, bool_, f_operator_visible, true, S);
    add_fn(g, "pg_opclass_is_visible", {oid}, bool_, f_opclass_visible, true, S);
    add_fn(g, "pg_opfamily_is_visible", {oid}, bool_, f_opfamily_visible, true, S);
    add_fn(g, "pg_conversion_is_visible", {oid}, bool_, f_conversion_visible, true, S);
    add_fn(g, "pg_statistics_obj_is_visible", {oid}, bool_, f_statistics_obj_visible, true, S);
    add_fn(g, "pg_ts_config_is_visible", {oid}, bool_, f_ts_config_visible, true, S);
    add_fn(g, "pg_ts_dict_is_visible", {oid}, bool_, f_ts_dict_visible, true, S);
    add_fn(g, "pg_ts_parser_is_visible", {oid}, bool_, f_ts_parser_visible, true, S);
    add_fn(g, "pg_ts_template_is_visible", {oid}, bool_, f_ts_template_visible, true, S);
    add_fn(g, "pg_tablespace_location", {oid}, text, f_tablespace_location, true, S);
    add_fn(g, "pg_char_to_encoding", {name}, int4, f_char_to_encoding, true, S);
    add_fn(g, "getdatabaseencoding", {}, name, f_database_encoding, true, S);
    add_fn(g, "pg_describe_object", {oid, oid, int4}, text, f_describe_object, true, S);
    add_srf(g, "pg_available_extensions", {}, record);
    const_cast<func_info&>(*g.by_name["pg_available_extensions"].back()).out_columns = {
        {"name", name}, {"default_version", text}, {"location", text}, {"comment", text}};
    add_fn(g, "format_type", {oid, int4}, text, f_format_type, false, S);
    add_fn(g, "to_regtype", {text}, regtype, f_to_regtype, true, S);
    add_fn(g, "to_regclass", {text}, regclass, f_to_regclass, true, S);
    add_fn(g, "pg_get_partkeydef", {oid}, text, f_partkeydef, true, S);
    add_fn(g, "pg_partition_root", {regclass}, regclass, f_partition_root, true, S);
    add_fn(g, "pg_get_partition_constraintdef", {oid}, text, f_partition_constraintdef, true, S);
    add_fn(g, "satisfies_hash_partition", {oid, int4, int4, any}, bool_, f_satisfies_hash, false, S, true);
    add_srf(g, "pg_partition_tree", {regclass}, record);
    {
        auto& f = const_cast<func_info&>(*g.by_name["pg_partition_tree"].back());
        f.vol = S;
        f.out_columns = {{"relid", regclass}, {"parentrelid", regclass}, {"isleaf", bool_}, {"level", int4}};
    }
    add_srf(g, "pg_partition_ancestors", {regclass}, regclass);
    {
        // Its column is its OUT parameter's, relid, which psql's \d joins on.
        auto& f = const_cast<func_info&>(*g.by_name["pg_partition_ancestors"].back());
        f.vol = S;
        f.out_name = "relid";
    }
    add_fn(g, "pg_get_replica_identity_index", {regclass}, regclass, f_replica_identity_index, true, S);
    // setval(pg_get_serial_sequence(...), n): text reaches regclass implicitly, as Postgres' text_regclass cast.
    add_cast(g, text, regclass, cast_context::implicit, f_text_regclass);
    add_cast(g, varchar, regclass, cast_context::implicit, f_text_regclass);
    for (const type_oid to : {text, varchar})
    {
        add_cast(g, regclass, to, cast_context::assignment, reg_to_text<regclass>);
        add_cast(g, regtype, to, cast_context::assignment, reg_to_text<regtype>);
        add_cast(g, regproc, to, cast_context::assignment, reg_to_text<regproc>);
        add_cast(g, regprocedure, to, cast_context::assignment, reg_to_text<regprocedure>);
        add_cast(g, regnamespace, to, cast_context::assignment, reg_to_text<regnamespace>);
        add_cast(g, regrole, to, cast_context::assignment, reg_to_text<regrole>);
        add_cast(g, regdatabase, to, cast_context::assignment, reg_to_text<regdatabase>);
    }
    add_fn(g, "to_regnamespace", {text}, oid, f_to_regnamespace, true, S);
    add_fn(g, "to_regrole", {text}, regrole, f_to_regrole, true, S);
    add_fn(g, "to_regdatabase", {text}, regdatabase, f_to_regdatabase, true, S);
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
    add_fn(g, "pg_get_viewdef", {text}, text, f_get_viewdef_t, true, S);
    add_fn(g, "pg_get_viewdef", {text, bool_}, text, f_get_viewdef_t, true, S);
    add_fn(g, "pg_get_ruledef", {oid}, text, f_get_ruledef, true, S);
    add_fn(g, "pg_get_ruledef", {oid, bool_}, text, f_get_ruledef, true, S);
    add_fn(g, "pg_get_functiondef", {oid}, text, f_get_functiondef, true, S);
    add_fn(g, "pg_get_function_arguments", {oid}, text, f_get_function_arguments, true, S);
    add_fn(g, "pg_get_function_identity_arguments", {oid}, text, f_get_function_identity_arguments, true, S);
    add_fn(g, "pg_get_function_result", {oid}, text, f_get_function_result, true, S);
    add_fn(g, "pg_get_function_sqlbody", {oid}, text, f_get_function_sqlbody, true, S);
    // The privilege tests: their argument kinds after the '#', for the session to tell a name from an OID.
    add_fn(g, "has_table_privilege", {text, text}, bool_, f_has_table_tt, true, S);
    add_fn(g, "has_table_privilege", {oid, text}, bool_, f_has_table_ot, true, S);
    add_fn(g, "has_table_privilege", {name, text, text}, bool_, f_has_table_ntt, true, S);
    add_fn(g, "has_table_privilege", {name, oid, text}, bool_, f_has_table_not, true, S);
    add_fn(g, "has_table_privilege", {oid, text, text}, bool_, f_has_table_ott, true, S);
    add_fn(g, "has_table_privilege", {oid, oid, text}, bool_, f_has_table_oot, true, S);
    add_fn(g, "has_schema_privilege", {text, text}, bool_, f_has_schema_tt, true, S);
    add_fn(g, "has_schema_privilege", {oid, text}, bool_, f_has_schema_ot, true, S);
    add_fn(g, "has_schema_privilege", {name, text, text}, bool_, f_has_schema_ntt, true, S);
    add_fn(g, "has_schema_privilege", {name, oid, text}, bool_, f_has_schema_not, true, S);
    add_fn(g, "has_schema_privilege", {oid, text, text}, bool_, f_has_schema_ott, true, S);
    add_fn(g, "has_schema_privilege", {oid, oid, text}, bool_, f_has_schema_oot, true, S);
    add_fn(g, "has_database_privilege", {text, text}, bool_, f_has_database_tt, true, S);
    add_fn(g, "has_database_privilege", {oid, text}, bool_, f_has_database_ot, true, S);
    add_fn(g, "has_database_privilege", {name, text, text}, bool_, f_has_database_ntt, true, S);
    add_fn(g, "has_database_privilege", {name, oid, text}, bool_, f_has_database_not, true, S);
    add_fn(g, "has_database_privilege", {oid, text, text}, bool_, f_has_database_ott, true, S);
    add_fn(g, "has_database_privilege", {oid, oid, text}, bool_, f_has_database_oot, true, S);
    add_fn(g, "has_sequence_privilege", {text, text}, bool_, f_has_sequence_tt, true, S);
    add_fn(g, "has_sequence_privilege", {oid, text}, bool_, f_has_sequence_ot, true, S);
    add_fn(g, "has_sequence_privilege", {name, text, text}, bool_, f_has_sequence_ntt, true, S);
    add_fn(g, "has_sequence_privilege", {name, oid, text}, bool_, f_has_sequence_not, true, S);
    add_fn(g, "has_sequence_privilege", {oid, text, text}, bool_, f_has_sequence_ott, true, S);
    add_fn(g, "has_sequence_privilege", {oid, oid, text}, bool_, f_has_sequence_oot, true, S);
    add_fn(g, "has_function_privilege", {text, text}, bool_, f_has_function_tt, true, S);
    add_fn(g, "has_function_privilege", {oid, text}, bool_, f_has_function_ot, true, S);
    add_fn(g, "has_function_privilege", {name, text, text}, bool_, f_has_function_ntt, true, S);
    add_fn(g, "has_function_privilege", {name, oid, text}, bool_, f_has_function_not, true, S);
    add_fn(g, "has_function_privilege", {oid, text, text}, bool_, f_has_function_ott, true, S);
    add_fn(g, "has_function_privilege", {oid, oid, text}, bool_, f_has_function_oot, true, S);
    add_fn(g, "has_column_privilege", {text, text, text}, bool_, f_has_column_ttt, true, S);
    add_fn(g, "has_column_privilege", {oid, text, text}, bool_, f_has_column_ott, true, S);
    add_fn(g, "has_column_privilege", {text, int2, text}, bool_, f_has_column_t2t, true, S);
    add_fn(g, "has_column_privilege", {oid, int2, text}, bool_, f_has_column_o2t, true, S);
    add_fn(g, "has_column_privilege", {name, text, text, text}, bool_, f_has_column_nttt, true, S);
    add_fn(g, "has_column_privilege", {name, oid, text, text}, bool_, f_has_column_nott, true, S);
    add_fn(g, "has_column_privilege", {oid, text, text, text}, bool_, f_has_column_ottt, true, S);
    add_fn(g, "has_column_privilege", {oid, oid, text, text}, bool_, f_has_column_oott, true, S);
    add_fn(g, "pg_has_role", {name, text}, bool_, f_has_role_nt, true, S);
    add_fn(g, "pg_has_role", {oid, text}, bool_, f_has_role_ot, true, S);
    add_fn(g, "pg_has_role", {name, name, text}, bool_, f_has_role_nnt, true, S);
    add_fn(g, "pg_has_role", {name, oid, text}, bool_, f_has_role_not, true, S);
    add_fn(g, "pg_has_role", {oid, name, text}, bool_, f_has_role_ont, true, S);
    add_fn(g, "pg_has_role", {oid, oid, text}, bool_, f_has_role_oot, true, S);
    add_fn(g, "pg_encoding_to_char", {int4}, name, f_encoding_to_char, true, S);
    add_fn(g, "pg_get_serial_sequence", {text, text}, text, f_get_serial_sequence, true, S);
    add_fn(g, "pg_relation_size", {regclass}, int8, f_relation_bytes<0>, true, volatility::volatile_);
    add_fn(g, "pg_total_relation_size", {regclass}, int8, f_relation_bytes<1>, true, volatility::volatile_);
    add_fn(g, "pg_table_size", {regclass}, int8, f_relation_bytes<2>, true, volatility::volatile_);
    add_fn(g, "pg_indexes_size", {regclass}, int8, f_relation_bytes<3>, true, volatility::volatile_);
    add_fn(g, "pg_database_size", {name}, int8, f_database_size_name, true, volatility::volatile_);
    add_fn(g, "pg_database_size", {oid}, int8, f_database_size_oid, true, volatility::volatile_);
    add_fn(g, "pg_size_pretty", {int8}, text, size_pretty_fn);
    // No extended statistics, publications or triggers here: their catalogs are empty, these never see a row.
    add_fn(g, "pg_get_statisticsobjdef_columns", {oid}, text, f_get_expr_none, true, S);
    add_fn(g, "pg_get_triggerdef", {oid, bool_}, text, f_get_triggerdef, true, S);
    add_fn(g, "pg_get_triggerdef", {oid}, text, f_get_triggerdef, true, S);
    add_fn(g, "pg_relation_is_publishable", {regclass}, bool_, f_publishable, true, S);
}

}   // namespace socketley::sql::db::fn
