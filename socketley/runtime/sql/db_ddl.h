#pragma once
// DDL (plan sqldb_P61 8.9): CREATE TABLE/INDEX/SEQUENCE/VIEW/SCHEMA, ALTER, DROP, TRUNCATE and COMMENT turned into
// the catalog's descriptors -- the rows a transaction writes, the trees it makes and drops, the indexes to fill from
// a table's rows and the constraints to check over them -- with Postgres' names, refusals and dependencies.
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "db_bind.h"
#include "db_catalog.h"

namespace socketley::sql::db
{

// What a DDL statement needs of the transaction it runs in.
class ddl_env
{
public:
    virtual ~ddl_env() = default;
    // A tree made with the transaction (its pages come with the commit), for a table, an index or a sequence.
    virtual tree_id create_tree() = 0;
    // An OID for what has no tree (a constraint, a schema, an enum), not transactional.
    virtual oid new_oid() = 0;
    // Whether a change of the table queued a check that waits for the commit.
    virtual bool pending_events(tree_id) const { return false; }
    // --shards (plan P3): the slots a partitioned table's leaves spread over, and the database's own one.
    virtual uint32_t part_slots() const { return 1; }
    virtual uint32_t home_slot() const { return 0; }
};

struct ddl_effect
{
    std::vector<catalog_change> changes;
    // Rows of socketley_global (roles, a database's ACL): written at once, outside the transaction, as Postgres' shared
    // catalogs are not.
    std::vector<catalog_change> global_changes;
    std::vector<tree_id> dropped;                      // trees that go with the commit
    std::vector<tree_id> truncated;                    // TRUNCATE: each table's new tree, for the change feed
    bool parts{false};   // plan P3: tables on other shards change in their participants, before the rows here are filled
    // An index of a table with rows already: filled from them (and a unique one checked) before the commit.
    struct fill
    {
        std::shared_ptr<const relation_desc> table;
        oid index{0};
    };
    std::vector<fill> fills;
    // A table whose rows move to a tree of another key (ADD PRIMARY KEY): each row of `from` written into the
    // table's tree under its new key, before its indexes are filled.
    struct rewrite
    {
        std::shared_ptr<const relation_desc> table;
        tree_id from{0};
        bool same_key{false};   // VACUUM FULL: each row under the key it had, copied as stored
    };
    std::vector<rewrite> rewrites;
    // ALTER COLUMN TYPE that changes stored values: the rows stay under `hidden` (the table as stored, its old trees)
    // and go into the table's new trees by INSERT ... SELECT, each converted column computed by its USING expression
    // (or the column itself, cast by the INSERT); `hidden` leaves the catalog after.
    struct conversion
    {
        std::shared_ptr<const relation_desc> table;
        oid hidden{0};
        std::map<int16_t, std::string> using_sql;      // by attnum
    };
    std::vector<conversion> conversions;
    // A constraint added to a table with rows: every row tested before the commit (23514, 23502, 23503, 23P01).
    struct validation
    {
        std::shared_ptr<const relation_desc> table;
        // rows: any row meeting `condition` is the error 23514 `constraint` names (a partition's bound).
        // referenced: `condition` reads the key (`names`) of a row of `table` still referencing a partition detached,
        // the error 23503 `constraint` names.
        enum class kind : uint8_t { check, not_null, foreign, domain_not_null, domain_check, rows, referenced, exclusion } k{kind::check};
        std::string constraint;                        // its name (check, foreign), or the column (not_null, domain_*)
        std::string condition{};                       // domain_check: the CHECK over the column; rows: the WHERE
        std::string names{};                           // referenced: the key's columns, for the DETAIL
    };
    std::vector<validation> validations;
    // A sequence set to a value (RESTART, TRUNCATE ... RESTART IDENTITY): its state tree and the next value.
    std::vector<std::pair<tree_id, int64_t>> sequence_sets;
    // A sequence altered without RESTART: what it is now and the increment before, its values going on from the last.
    struct sequence_rebase
    {
        sequence_desc now;
        std::string name;
        int64_t increment{0};
    };
    std::vector<sequence_rebase> sequence_rebases;
    std::vector<std::pair<oid, std::string>> added_labels;   // ALTER TYPE ... ADD VALUE, by enum
    // A column ADD COLUMN gave a default that is not one constant (now(), a sequence's nextval): each row there
    // takes it by UPDATE ... SET col = DEFAULT, after the indexes are filled and before the constraints are checked.
    struct column_fill
    {
        oid relation{0};
        std::string column;
    };
    std::vector<column_fill> column_fills;
    // CREATE MATERIALIZED VIEW and REFRESH: the view's rows put in by an INSERT of its query once the catalog holds it.
    struct view_fill
    {
        oid relation{0};
        bool concurrently{false};                      // REFRESH ... CONCURRENTLY: no two equal rows without a NULL
    };
    std::optional<view_fill> view_rows;
    // A temporary table made with ON COMMIT DELETE ROWS or DROP: what the session does to it at each commit.
    struct on_commit
    {
        oid relation{0};
        bool drop{false};                              // DROP, else DELETE ROWS
    };
    std::vector<on_commit> on_commits;
    std::string tag;                                   // the command tag: CREATE TABLE, DROP INDEX ...
    std::vector<std::string> notices;                  // "relation \"t\" already exists, skipping"
    // The catalog with this statement's changes, for the transaction's later statements.
    std::shared_ptr<const catalog_view> view;
};

// `s` against `cx.catalog`; false with `err` (42P07 exists, 42P01 missing, 2BP01 depended on, 0A000 not built ...).
bool execute_ddl(const ast::statement& s, const bind_context& cx, ddl_env& env, ddl_effect& out, bind_error& err);

// The statement kinds execute_ddl takes.
bool is_ddl(ast::stmt_kind k);
// The command a DDL statement is, as Postgres names it in its refusals (CREATE TABLE, DROP VIEW ...).
std::string ddl_command(const ast::statement& s);
// How many of the objects of a database's catalog `v` each role owns or holds rights on, by role.
catalog_view::role_refs role_refs_in(const catalog_view& v);

}   // namespace socketley::sql::db
