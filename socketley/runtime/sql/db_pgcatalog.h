#pragma once
// The system catalogs and information_schema (plan sqldb_P61 6.5): what psql's \d family, pg_dump, the drivers'
// type lookups and the ORMs read, made from one catalog view when a statement reads them, in Postgres' text forms.
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "db_acl.h"
#include "db_catalog.h"
#include "db_relstats.h"
#include "db_txn.h"

namespace socketley::sql::db
{

// A cursor as pg_cursors shows it; its creation in µs since 2000-01-01 UTC.
class lock_manager;
class db_engine;

struct cursor_activity
{
    std::string name, statement;
    bool holdable{false}, binary{false}, scrollable{false};
    int64_t created{0};
};

// A signed-in session as pg_stat_activity shows it; times in µs since 2000-01-01 UTC, 0 for none.
struct backend_activity
{
    uint32_t pid{0};
    std::string database, user, application_name, client_addr, state, query;
    int32_t client_port{-1};
    int64_t backend_start{0}, xact_start{0}, query_start{0}, state_change{0};
};

// A walsender streaming a slot, as pg_stat_replication shows it.
struct sender_activity
{
    uint32_t pid{0};
    std::string user, application_name, client_addr;
    int32_t client_port{-1};
    int64_t backend_start{0}, reply_time{0};   // Postgres' epoch, µs; 0 for none
    bool catchup{false};
    uint64_t sent{0}, write{0}, flush{0}, apply{0};
};

// A database's counters as pg_stat_database and pg_stat_checkpointer show them, since the process began.
struct database_activity
{
    std::string name;
    uint64_t xact_commit{0}, xact_rollback{0}, blks_read{0}, blks_hit{0};
    uint64_t tup_returned{0}, tup_fetched{0}, tup_inserted{0}, tup_updated{0}, tup_deleted{0};
    uint64_t deadlocks{0}, checkpoints{0};
};

struct system_context
{
    std::string user, database;
    bool superuser{false};
    const std::map<std::string, std::string, std::less<>>* settings{nullptr};
    const std::map<std::string, std::string, std::less<>>* boot_settings{nullptr};   // each setting's value at start
    std::vector<std::string> search_path;   // as set, the session's temporary schema left out unless named in it
    uint32_t pid{0};
    std::string temp_schema;                // pg_temp_N, empty while the session has made none
    std::string session_user;
    std::shared_ptr<const std::vector<account_role>> accounts;
    std::shared_ptr<const std::vector<std::string>> groups;   // the signed-in idp account's groups, roles it is in
    principal who;                          // the current role and what it inherits
    std::shared_ptr<const catalog_view> global;   // socketley_global's catalog: the databases pg_database lists
    // The runtime's sessions (pg_stat_activity), and a cancel or an end of one (1 sent, 0 no such session, -1 not
    // allowed); none for a session outside a runtime.
    std::function<std::vector<backend_activity>()> backends;
    std::function<int(uint32_t pid, bool terminate)> signal;
    // pg_cursors: the session's open cursors.
    std::function<std::vector<cursor_activity>()> cursors;
    // pg_prepared_xacts: the database's prepared transactions, none outside a database's engine.
    const txn_manager* txns{nullptr};
    // pg_stat_lock's counts, none outside a database's engine; pg_stat_recovery's row on a mirror, its replayed position.
    const lock_manager* locks{nullptr};
    // pg_stat_*_tables' and _indexes' counters, none outside a database's engine.
    const rel_stats_maps* rel_stats{nullptr};
    std::optional<uint64_t> replayed;
    // pg_replication_slots: the database's slots, each a row of the view's columns as text (db_logical.h).
    std::function<std::vector<std::vector<std::optional<std::string>>>()> slots;
    // pg_stat_replication_slots' rows, and the database's walsenders for pg_stat_replication.
    std::function<std::vector<std::vector<std::optional<std::string>>>()> slot_stats;
    std::function<std::vector<sender_activity>()> senders;
    // pg_stat_database's counters of this shard's databases, as pg_stat_activity is this shard's sessions.
    std::function<std::vector<database_activity>()> databases;
    // pg_locks' rows: every lock held or waited for in this shard's databases.
    std::function<std::vector<std::vector<std::optional<std::string>>>()> lock_rows;
    // A stored expression of `rel` as ruleutils prints it (index expressions, predicates, a domain's CHECK over its
    // VALUE), none where it cannot.
    std::function<std::optional<std::string>(const std::shared_ptr<const relation_desc>& rel, const std::string& sql,
                                             bool pretty, bool domain_value)>
        rule;
    // The type of a stored expression of `rel` (an index expression's, for its operator class), none where it binds not.
    std::function<std::optional<type_oid>(const std::shared_ptr<const relation_desc>& rel, const std::string& sql)>
        expr_type;
    // Whether a view is automatically updatable, and which of its columns are (db_bind's view_updatability).
    std::function<bool(const std::shared_ptr<const relation_desc>& view, std::vector<bool>& columns)> view_updatable;
    // The relations a view's query names (db_bind's view_references): its _RETURN rule's dependencies in pg_depend.
    std::function<std::vector<oid>(const std::shared_ptr<const relation_desc>& view)> view_refs;
    // pg_sequences' last_value: the last value given, none before the first or without the right to read it.
    std::function<std::optional<int64_t>(uint32_t seq)> sequence_last;
};

using system_row = std::vector<std::optional<std::string>>;

// The rows of system relation `relation` (db_catalog's system_relation), its columns in order; false for one that
// is none.
bool system_rows(uint32_t relation, const catalog_view& cat, const system_context& cx, std::vector<system_row>& out);
// A database's counters, read off its engine.
database_activity activity_of(std::string name, db_engine& e);
// pg_locks' rows of database `id`'s engine, each owner's session numbered by `pid_of` (NULL where it has none).
void lock_rows_of(db_engine& e, oid id, const std::unordered_map<uint64_t, uint32_t>& pid_of,
                  std::vector<system_row>& out);
// pg_get_publication_tables(names): per publication and table it publishes, pubid, relid, attrs (int2vector text) and
// qual (its row filter, NULL for none), as Postgres 18 answers it; false with 42704 for a publication that is not.
bool publication_tables(const catalog_view& cat, const std::vector<std::string>& names, std::vector<system_row>& out,
                        std::string& missing);
// pg_partition_tree(rel): relid, parentrelid, isleaf, level of the relation and every partition below it;
// pg_partition_ancestors(rel): relid of the relation and each table above it. No rows for a relation that is neither.
bool catalog_rows(std::string_view name, std::span<const std::optional<std::string>> args, const catalog_view& cat,
                  std::vector<system_row>& out, db_error& err);

// A function that reads the catalog or the session (db_funcs_catalog's): false with `err`.
bool catalog_call(std::string_view name, std::span<const std::optional<std::string>> args, const catalog_view& cat,
                  const system_context& cx, std::optional<std::string>& out, db_error& err);

// A type as format_type writes it: Postgres' SQL names, its typmod, [] for an array.
// A name as text, maybe qualified and quoted, into its parts: unquoted ones folded to lower case.
std::vector<std::string> name_parts(std::string_view text);
std::string format_type(type_oid t, int32_t typmod);
// The same with an enum qualified by its schema where the search path would not find it, as TypeIsVisible decides.
std::string format_type(const catalog_view& cat, type_oid t, int32_t typmod, const std::vector<std::string>& path);

// A role's OID as the system catalogs show it: 10 for the bootstrap superuser, a stable number for the others.
oid role_oid(std::string_view name);
// The OID of a role the catalog keeps, else role_oid(name).
oid role_oid(const catalog_view& cat, std::string_view name);

// What regrole and regdatabase name beside a database's catalog: the cluster's roles and databases, the accounts.
struct reg_globals
{
    const catalog_view* global{nullptr};
    const std::vector<account_role>* accounts{nullptr};
    std::string database;   // the session's, the one database there is without `global`
};
// regrolein and regdatabasein: the OID of the role or database `name` is, none for one there is not.
std::optional<oid> reg_in(type_oid t, const catalog_view& cat, const reg_globals& g, std::string_view name);
// regroleout and regdatabaseout: the name of `id`, none for an OID that is no role or database.
std::optional<std::string> reg_out(type_oid t, const catalog_view& cat, const reg_globals& g, oid id);

// A btree class `named` for a part of type `t`: 1 when it takes the type, -1 when it is another type's, 0 when no
// class has the name.
int btree_class_fit(const catalog_view& cat, const std::string& named, type_oid t);

// pg_get_constraintdef's text of `r`'s constraint `c`, every table it names qualified by its schema.
std::string constraint_definition(const catalog_view& cat, const relation_desc& r, const constraint_desc& c);

}   // namespace socketley::sql::db
