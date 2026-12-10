// DDL into catalog descriptors, as Postgres' tablecmds.c, indexcmds.c, sequence.c and dependency.c decide it.
#include "db_ddl.h"
#include "db_collation.h"
#include "db_gin.h"
#include "db_gist.h"
#include "db_gist_tree.h"
#include "db_range.h"
#include "db_trigger.h"
#include "db_pgcatalog.h"
#include "db_partition.h"

#include <cctype>
#include <cerrno>
#include <algorithm>
#include <charconv>
#include <numeric>
#include <functional>
#include <cstdlib>
#include <map>
#include <optional>
#include <set>
#include <tuple>

#include "db_bind_internal.h"
#include "db_plan_internal.h"
#include "db_txn.h"
#include "db_hnsw.h"
#include "db_vector.h"
#include "db_datetime.h"
#include "../../shared/sql/pg_auth.h"

namespace socketley::sql::db
{

namespace
{

// The longest identifier Postgres keeps (NAMEDATALEN - 1).
constexpr size_t name_max = 63;

class ddl
{
public:
    ddl(const bind_context& cx, ddl_env& env, ddl_effect& out, bind_error& err)
        : m_cx(cx), m_env(env), m_out(out), m_err(err), m_binder(cx, err)
    {
        m_cur = std::shared_ptr<const catalog_view>(cx.catalog, [](const catalog_view*) {});
        m_g = cx.global;
    }

    bool run(const ast::statement& s);
    // Whether a change of the statement did not apply to the catalog (apply()).
    bool unapplied() const { return m_unapplied; }
    // Postgres' clones of a foreign key (CloneFkReferencing, addFkRecurseReferenced) made, kept in step and dropped as
    // the constraints and partitions now are: a partition holds its table's keys, and a key referencing a partitioned
    // table holds one per partition of it, which that partition's changes answer to.
    void sync_fk_clones();

private:
    // A message may carry its DETAIL and HINT after it, as psql prints them; they go to their own fields.
    bool fail(std::string_view sqlstate, std::string message, ast::loc_t loc = 0)
    {
        m_err.sqlstate = std::string(sqlstate);
        if (const size_t h = message.find("\nHINT:  "); h != std::string::npos)
        {
            m_err.hint = message.substr(h + 8);
            message.resize(h);
        }
        if (const size_t d = message.find("\nDETAIL:  "); d != std::string::npos)
        {
            m_err.detail = message.substr(d + 10);
            message.resize(d);
        }
        m_err.message = std::move(message);
        m_err.position = loc ? loc + 1 : 0;
        return false;
    }
    void notice(std::string text) { m_out.notices.push_back(std::move(text)); }
    // The changes taken into the statement's own view of the catalog.
    void apply(std::vector<catalog_change> ch)
    {
        // Every view stays alive for the statement: descriptors read from one, and loops over it, outlive a change.
        // A change the catalog cannot take (a row of a kind it does not read) fails the statement here, not later
        // through a view that is not there.
        auto next = catalog::with(*m_cur, ch);
        if (!next)
        {
            m_unapplied = true;
            return;
        }
        m_keep.push_back(m_cur);
        m_cur = std::move(next);
        m_out.changes.insert(m_out.changes.end(), std::make_move_iterator(ch.begin()), std::make_move_iterator(ch.end()));
    }
    // Roles and databases' ACLs: socketley_global's catalog when the runtime has one, else the database's.
    const catalog_view& rcat() const { return m_g ? *m_g : *m_cur; }
    void apply_global(std::vector<catalog_change> ch)
    {
        if (!m_g)
            return apply(std::move(ch));
        auto next = catalog::with(*m_g, ch);
        if (!next)
        {
            m_unapplied = true;
            return;
        }
        m_keep.push_back(m_g);
        m_g = std::move(next);
        m_out.global_changes.insert(m_out.global_changes.end(), std::make_move_iterator(ch.begin()),
                                    std::make_move_iterator(ch.end()));
    }
    void put(const relation_desc& r)
    {
        std::vector<catalog_change> ch;
        if (r.k == relation_desc::kind::table || r.k == relation_desc::kind::partitioned ||
            (has_row_type(r) && !r.row_type))
        {
            relation_desc named = r;
            if (r.k == relation_desc::kind::table || r.k == relation_desc::kind::partitioned)
                sync_not_null(named);
            if (has_row_type(named) && !named.row_type)
                named.row_type = row_type_oid();
            catalog::put_relation(named, ch);
        }
        else
            catalog::put_relation(r, ch);
        apply(std::move(ch));
    }
    // A new relation's row type OID: the database's, in a slot no relation of it holds.
    oid row_type_oid();
    // Postgres 18's not-null constraints: one per NOT NULL column, by the name asked for or <table>_<column>_not_null,
    // made and dropped with the column's flag, which stays what enforces it.
    void sync_not_null(relation_desc& r);
    // A NOT NULL that names its constraint, or adds it NOT VALID: kept until the table is put.  42601 for two names.
    bool wish_not_null(const relation_desc& r, int16_t attnum, const std::string& name, bool not_valid);
    // Whether a constraint of r, or a NOT NULL waiting to be named, has the name; `except` a column's own not-null.
    bool constraint_named(const relation_desc& r, const std::string& name, int16_t except = 0) const;
    // A table being created: whether the not-null declarations of a column so far say NO INHERIT (-1: none yet).
    bool wish_inherit(const relation_desc& r, int16_t attnum, bool no_inherit, bool table_level);
    // CheckTableNotInUse: 55006 while a change of the table queued a check that waits for the commit.
    bool not_in_use(const relation_desc& r, std::string_view what)
    {
        return !m_env.pending_events(r.tree) ||
               fail("55006", "cannot " + std::string(what) + " \"" + r.name + "\" because it has pending trigger events");
    }
    // ALTER TABLE ... DROP CONSTRAINT: the names and kinds dropped on the table, which its partitions drop with it.
    std::set<std::pair<std::string, constraint_desc::kind>> m_dropped_kinds;
    std::set<oid> m_dropped_indexes;                     // and the indexes of the keys among them
    struct nn_wish
    {
        std::string name;
        bool not_valid{false};
        int8_t no_inherit{-1};
    };
    std::map<std::pair<oid, int16_t>, nn_wish> m_nn_wishes;
    std::set<oid> m_dropping;   // DROP TABLE's named tables


    // ── names ───────────────────────────────────────────────────────────────
    // Where a new object goes: its schema's name, or the first schema of the search path that exists.
    // `temp` asks for the session's temporary schema (made with this statement when it is not yet) and comes back
    // true also for a name written in pg_temp.
    bool creation_schema(const ast::qname& n, oid& schema, std::string& name, bool& temp);
    const relation_desc* lookup(const ast::qname& n, bool missing_ok, const char* what);
    bool name_taken(oid schema, std::string_view name) const;
    // Whether pg_type holds the name in the schema: an enum, a domain, a range or its multirange, a base or shell
    // type, or a relation's row type.
    bool type_taken(oid schema, std::string_view name) const;
    // An index by its (schema-qualified) name, found among its tables' entries; `owner` set to its table.
    const index_desc* index_named(const ast::qname& n, const relation_desc*& owner) const;
    // Postgres' ChooseRelationName: name1_name2_suffix as makeObjectName cuts it, numbered until free, also of the
    // indexes `r` is given.
    std::string choose(oid schema, const std::string& name1, const std::string& name2, const std::string& suffix,
                       const relation_desc* r = nullptr) const;
    bool owner(const relation_desc& r);

    // ── statements ──────────────────────────────────────────────────────────
    bool create_table(const ast::create_table_statement& s);
    bool create_index(const ast::create_index_statement& s);
    bool index_options(const std::vector<ast::option>& with, std::vector<std::string>& out);
    // GIN's reloptions, or with `gist` GiST's (fillfactor, buffering).
    bool gin_options(const std::vector<ast::option>& with, std::vector<std::string>& out, bool gist = false);
    bool vector_options(const std::string& method, const std::vector<ast::option>& with, std::vector<std::string>& out);
    std::string nextval_text(oid schema, const std::string& name) const;
    void follow_sequence(const relation_desc& before, const relation_desc& after);
    bool create_sequence(const ast::create_sequence_statement& s);
    bool create_view(const ast::create_view_statement& s);
    bool create_matview(const ast::create_view_statement& s);
    bool refresh(const ast::refresh_statement& s);
    bool create_schema(const ast::create_schema_statement& s);
    bool create_extension(const ast::create_extension_statement& s);
    bool publication(const ast::publication_statement& s);
    // A publication's objects into `d` (CREATE, ADD, SET); false with the error for one that cannot be published.
    bool publication_objects(const ast::publication_statement& s, publication_desc& d);
    // Relation or schema `id` gone: no publication names it any longer, as Postgres' dependencies drop its rows.
    void unpublish(oid id);
    bool create_type(const ast::create_type_statement& s);
    bool create_base_type(const ast::create_type_statement& s);
    // DROP TYPE of a base type or a shell: what is over it refuses (2BP01) or goes with it.
    bool drop_base(const base_type_desc& b, bool cascade);
    const base_type_desc* base_named(const ast::qname& n) const;
    // A key over a base type: its default btree class with a sort key (FUNCTION 99); `named` the class an index names.
    bool keyable(type_oid t, const std::string& named, ast::loc_t loc);
    bool create_opclass(const ast::create_opclass_statement& s);
    bool drop_opclasses(const ast::drop_statement& s);
    // A function's argument or result of a shell type: refused for LANGUAGE sql, else a NOTICE as Postgres gives.
    bool shell_use(type_oid t, const std::string& lang, bool result, ast::loc_t loc);
    bool alter_type(const ast::alter_type_statement& s);
    bool drop_type(const ast::qname& n, bool if_exists, bool cascade);
    bool create_domain(const ast::create_domain_statement& s);
    bool alter_domain(const ast::alter_domain_statement& s);
    bool drop_domain(const ast::qname& n, bool if_exists, bool cascade);
    const domain_desc* domain_named(const ast::qname& n) const;
    bool create_collation(const ast::create_collation_statement& s);
    bool drop_collation(const ast::qname& n, bool if_exists, bool cascade);
    bool alter_collation(const ast::alter_rename_statement& s);
    // A CHECK of a domain bound over VALUE; false with the binder's error.
    bool domain_check(const domain_desc& d, const ast::expr& e);
    // The live columns declared with domain `id`, each with its table.
    std::vector<std::pair<const relation_desc*, const column_desc*>> domain_columns(oid id) const;
    // An enum by its (schema-qualified) name, as a type name in a statement finds it; null for none.
    const enum_desc* enum_named(const ast::qname& n) const;
    // A range type by its name or its multirange's, by its schema or the search path.
    const range_desc* range_named(const ast::qname& n) const;
    // CREATE TYPE name AS RANGE (...): the range, its multirange and their arrays.
    bool create_range(const ast::create_type_statement& s);
    // A new enum's OID and its array's.
    std::pair<oid, oid> enum_oids(oid taken = 0);
    // 42602 for a label longer than Postgres' NAMEDATALEN allows.
    bool enum_label_fits(const std::string& label, ast::loc_t loc);
    // The columns, composite types' attributes and domains made of a type or its array, as Postgres' DETAIL names each.
    // What depends on a type, each line as Postgres words it; `made` gets the OID of each, the order they were made in.
    std::vector<std::pair<const relation_desc*, std::string>> type_users(oid id, oid array, const std::string& name,
                                                                         std::vector<oid>* made = nullptr) const;
    // A table or materialized view column that stores values of the type, itself or inside a composite; false for none.
    bool stored_user(oid id, oid array, const relation_desc*& rel, const column_desc*& col) const;
    // CREATE TYPE name AS (...): a composite type, a relation of kind composite whose columns are its attributes.
    bool create_composite(const ast::create_type_statement& s);
    // The users of a type (type_users) refused without CASCADE, with it dropped: columns, attributes, domains, views.
    bool drop_type_users(oid id, oid array, const std::string& what, const std::string& name, bool cascade,
                         ast::loc_t loc);
    // A composite type by its name, by its schema or the search path.
    const relation_desc* composite_named(const ast::qname& n) const;
    bool alter_table(const ast::alter_table_statement& s);
    // ALTER TABLE's commands on one relation; `child`: a partition the commands reach through its table, which takes
    // only those Postgres recurses.
    bool alter_relation(const ast::alter_table_statement& s, const relation_desc& self, bool child);
    bool attach_partition(relation_desc& parent, const ast::alter_table_cmd& c);
    // A partition's indexes like one of its parent's become part of it (index_desc::parent), as Postgres attaches them.
    static void link_indexes(relation_desc& part, const relation_desc& parent);
    // Whether index `y` of `b` is made as index `x` of `a`: its parts by name, its kind (Postgres' CompareIndexInfo).
    static bool same_index(const relation_desc& a, const index_desc& x, const relation_desc& b, const index_desc& y);
    bool detach_partition(relation_desc& parent, const ast::alter_table_cmd& c);
    // A default partition of `parent` is checked for rows that bound `b` takes (its validation queued).
    bool default_keeps_none(const relation_desc& parent, const partition_bound& b, oid self);
    // --shards: a new leaf of `parent` goes to the slot its remainder or its place among its siblings names (plan P3).
    void place_leaf(relation_desc& r, const relation_desc& parent);
    bool alter_index(const ast::alter_table_statement& s);
    bool alter_sequence(const ast::alter_sequence_statement& s);
    bool alter_rename(const ast::alter_rename_statement& s);
    bool drop(const ast::drop_statement& s);
    bool create_function(const ast::create_function_statement& s);
    bool create_trigger(const ast::create_trigger_statement& s);
    bool drop_functions(const ast::drop_statement& s);
    bool alter_function(const ast::alter_function_statement& s);
    // The function a name and maybe a signature name; null without an error for none when `missing_ok`.
    bool function_named(const ast::qname& n, const std::vector<ast::type_name>* signature,
                        bool missing_ok, const function_desc*& out, std::string& shown);
    bool drop_trigger(const ast::drop_statement& s);
    bool create_operator(const ast::create_operator_statement& s);
    bool drop_operators(const ast::drop_statement& s);
    bool create_cast(const ast::create_cast_statement& s);
    bool drop_cast(const ast::drop_statement& s);
    // An operator's argument type as written, NONE (0) for a prefix operator's missing left one.
    bool operator_type(const ast::type_name& t, type_oid& out);
    // The operator a name and its argument types name, by its schema or the search path; null for none.
    const operator_desc* operator_named(const ast::qname& n, type_oid left, type_oid right) const;
    // operator ===(integer,integer) and cast from integer to text, as Postgres' messages name them.
    std::string operator_text(const operator_desc& o) const;
    std::string cast_text(type_oid source, type_oid target) const;
    // Who owns a type: its CREATE TYPE's role, the bootstrap role for a built-in one.
    std::string type_owner(type_oid t) const;
    // The operators and casts that use a function or a type, dropped; the caller refused them without CASCADE.
    bool drop_operator_users(oid function, oid type, oid array, bool tell = true);
    bool policy(const ast::policy_statement& s);
    bool drop_policy(const ast::drop_statement& s);
    // A policy's expression bound over its table, as its WHERE: its column references to `attnum` into `refs`.
    bool bind_policy(const relation_desc& t, const std::string& sql, bind_error& be, int16_t attnum = 0,
                     std::vector<ast::column_ref*>* refs = nullptr, std::vector<ast::statement_ptr>* tree = nullptr);
    // Column `attnum` of `r` renamed to `to` in its policies, or with `to` null, whether any policy names it in `uses`.
    bool policies_on_column(relation_desc& r, int16_t attnum, const std::string* to, std::string& uses);
    // A type of a function's argument or result: trigger, void and record beside the catalog's types.
    bool function_type(const ast::type_name& t, type_ref& out);
    bool truncate(const ast::truncate_statement& s);
    bool vacuum_full(const ast::vacuum_statement& s);
    bool reindex(const ast::vacuum_statement& s);
    bool cluster_index_of(const relation_desc& r, const std::string& name, oid& out);
    bool comment(const ast::comment_statement& s);
    bool grant(const ast::grant_statement& s);
    bool grant_role(const ast::grant_role_statement& s);
    bool role_statement(const ast::role_statement& s);
    bool create_role(const ast::role_statement& s);
    bool alter_role(const ast::role_statement& s);
    bool drop_roles(const ast::role_statement& s);
    bool drop_owned(const ast::role_statement& s);
    bool reassign_owned(const ast::role_statement& s);

    // ── roles and privileges ────────────────────────────────────────────────
    principal who() const;
    bool is_account(std::string_view name) const;
    bool role_exists(std::string_view name) const;
    // A role the statement names, CURRENT_USER and the like resolved; PUBLIC is "" where `public_ok`.
    bool role_name(const ast::role_spec& r, std::string& out, bool public_ok);
    // 42501 unless the current role is a superuser or has the privileges of `owner`.
    bool must_own(std::string_view owner, const char* what, const std::string& name);
    bool may_create_in(const schema_desc& s, ast::loc_t loc = 0);
    // The object's privilege rows made `items`, in their order.
    void write_acl(oid object, const std::string& owner, std::vector<privilege_desc> items, bool global = false);
    void drop_acl(oid object);
    // The owner's place in an ACL taken by `to`, as a change of owner does.
    void move_acl(oid object, const std::string& from, const std::string& to, bool global = false);
    void move_names_in_acl(oid object, const std::string& from, const std::string& to, bool global = false);
    // ALTER ... OWNER TO of relation `t` into its copy `r`, with its owned sequences.
    bool owner_to(const relation_desc& t, const ast::role_spec& spec, relation_desc& r);
    bool role_options(const ast::role_statement& s, role_desc& d, bool create, bool& changes_super);
    bool rename_role(const std::string& from, const std::string& to);
    std::string dependents_of(const std::string& role) const;
    bool owned_by(const ast::role_statement& s, std::vector<std::string>& roles);
    std::string schema_of(oid id) const;
    // A relation's name as Postgres' messages give it: qualified when the search path would not find it by name.
    std::string shown_name(const relation_desc& r) const;

    // ── parts ───────────────────────────────────────────────────────────────
    bool column_type(const ast::type_name& t, type_ref& out, bool& serial, type_oid& serial_type,
                     oid* domain = nullptr);
    bool add_column(relation_desc& r, const ast::column_def& c, std::vector<ast::constraint>& table_constraints,
                    bool existing);
    // GetAttributeCompression: a column's attcompression for its COMPRESSION clause, false with Postgres' refusal.
    bool compression_of(const std::string& method, type_ref t, char& out, ast::loc_t loc);
    bool add_constraint(relation_desc& r, const ast::constraint& c, bool existing);
    // The primary key dropped: the rows move to a hidden row id and the other indexes are filled again for it.
    bool drop_primary_key(relation_desc& r);
    // A column's COLLATE: C and POSIX are the byte order the runtime compares by; any other does not exist here.
    bool column_collation(const ast::qname& n, type_ref t, oid& out);
    // ALTER COLUMN TYPE that changes stored values: the table's rows parked under a hidden relation for an INSERT to convert.
    bool convert_column(relation_desc& r, const column_desc& col, const ast::alter_table_cmd& c);
    bool sequence_from(const ast::sequence_options& o, sequence_desc& d, bool alter, std::optional<int64_t>* restart);
    // A sequence owned by `r`'s column `attnum`, its default nextval of it.
    bool owned_sequence(relation_desc& r, column_desc& c, const ast::sequence_options* o,
                        const sequence_desc* like = nullptr);
    // CREATE TABLE's LIKE: the source's columns into `r`, and what INCLUDING names of the rest for after them.
    struct like_rest
    {
        std::vector<index_desc> indexes;
        std::vector<std::pair<int16_t, std::string>> comments;
    };
    bool like_table(relation_desc& r, const ast::qname& src, const std::string& how,
                    std::vector<ast::constraint>& table_constraints, like_rest& rest);
    // PARTITION BY's key over `r`'s columns, checked as Postgres' ComputePartitionAttrs checks it.
    bool partition_key_of(relation_desc& r, const ast::create_table_statement& s);
    // A partition's bound against `parent`'s key, each value made the key column's type and kept in its text form.
    bool partition_bound_of(const relation_desc& parent, const ast::partition_bound_spec& b, partition_bound& out);
    // A partition's own column options (PARTITION OF p (a NOT NULL, b DEFAULT 1, CHECK ...)) over the columns it took.
    bool partition_column_options(relation_desc& r, const ast::create_table_statement& s,
                                  std::vector<ast::constraint>& table_constraints);
    // A unique index of a partitioned table holds every column of its key (Postgres' DefineIndex).
    bool unique_covers_key(const relation_desc& r);
    // Whether `r` is partitioned by a key that reads column `attnum`, as a column or in an expression.
    static bool keys_on(const relation_desc& r, int16_t attnum)
    {
        const auto& k = r.partitioning;
        return k && (std::find(k->columns.begin(), k->columns.end(), attnum) != k->columns.end() ||
                     std::find(k->expr_columns.begin(), k->expr_columns.end(), attnum) != k->expr_columns.end());
    }
    // Column `attnum` of `r` renamed to `to` in its key's expressions.
    void rename_in_partition_key(relation_desc& r, int16_t attnum, const std::string& to);
    // A DEFAULT binds as Postgres binds it at CREATE, over `e` as written when there is one.
    bool check_default(const relation_desc& r, const column_desc& c, const std::string& sql, const ast::expr* e);
    bool on_update(const relation_desc& r, column_desc& c, const ast::expr& e, ast::loc_t loc);
    std::vector<int16_t> attnums(const relation_desc& r, const std::vector<std::string>& names, ast::loc_t loc, bool& ok,
                                 const char* missing = "named in key");
    // Drops a relation and, with `cascade`, what depends on it; without it 2BP01 for the first dependent.
    bool drop_relation(const relation_desc& r, bool cascade, std::set<oid>& gone);
    // The views whose query no longer binds once `gone` are gone.
    std::vector<const relation_desc*> dependent_views(const std::set<oid>& gone);
    // A relation (attnum 0) or one of its columns renamed, or moved to `schema`: the views and materialized views
    // over it name the new name, as Postgres' stored query holds the OID and not the name.
    void rename_in_views(oid rel, int16_t attnum, const std::string& new_name, oid schema = 0);
    std::shared_ptr<const relation_desc> shared(const relation_desc& r) const
    {
        for (const auto& sp : m_cur->relations())
            if (sp->id == r.id)
                return sp;
        return nullptr;
    }

    const bind_context& m_cx;
    ddl_env& m_env;
    ddl_effect& m_out;
    bind_error& m_err;
    detail::binder m_binder;
    std::shared_ptr<const catalog_view> m_cur;
    std::shared_ptr<const catalog_view> m_g;
    std::vector<std::shared_ptr<const catalog_view>> m_keep;
    bool m_unapplied{false};
    oid m_schema_override{0};   // CREATE SCHEMA's elements go into it
    // CREATE SCHEMA's foreign keys, added once all its tables are there: a table's own, or one the statement holds.
    struct deferred_fk
    {
        oid table;
        std::optional<ast::constraint> owned;
        const ast::constraint* given;
    };
    std::vector<deferred_fk>* m_deferred_fks{nullptr};
};

static void inherit_identity(relation_desc& part, const relation_desc& parent);
static void drop_inherited_identity(relation_desc& part, const relation_desc& parent);

// Whether `q` reads a temporary relation, in its FROM, its subqueries, its CTEs or its set operation's sides.
static bool reads_temporary(const query& q)
{
    for (const range_entry& e : q.rtable)
        if ((e.rel && e.rel->temporary) || (e.sub && reads_temporary(*e.sub)))
            return true;
    for (const cte_entry& c : q.ctes)
        if (c.q && reads_temporary(*c.q))
            return true;
    return (q.set_left && reads_temporary(*q.set_left)) || (q.set_right && reads_temporary(*q.set_right));
}

bool ddl::creation_schema(const ast::qname& n, oid& schema, std::string& name, bool& temp)
{
    name = n.last();
    if (name.size() > name_max)
        name.resize(name_max);
    if (n.parts.size() > 2)
        return fail("0A000", "cross-database references are not implemented: " + n.parts[0], n.loc);
    const bool in_temp = n.parts.size() == 2 && (n.parts[0] == "pg_temp" || n.parts[0] == m_cx.temp_schema);
    if (n.parts.size() == 2 && !in_temp)
    {
        if (temp)
            return fail("42P16", "cannot create temporary relation in non-temporary schema", n.loc);
        if (other_temp_schema(m_cx, n.parts[0]))
            return fail("0A000", "cannot create relations in temporary schemas of other sessions", n.loc);
        const schema_desc* s = m_cur->schema(n.parts[0]);
        if (!s)
            return fail("3F000", "schema \"" + n.parts[0] + "\" does not exist", n.loc);
        schema = s->id;
        return may_create_in(*s, n.loc);
    }
    if (temp || in_temp)
    {
        temp = true;
        if (m_cx.temp_schema.empty())
            return fail("0A000", "this session cannot make temporary relations", n.loc);
        if (const schema_desc* s = m_cur->schema(m_cx.temp_schema))
        {
            schema = s->id;
            return true;
        }
        // The session's first: its schema comes with it, as InitTempTableNamespace makes it.
        schema_desc d;
        d.id = m_env.new_oid();
        d.name = m_cx.temp_schema;
        d.owner = m_cx.user;
        std::vector<catalog_change> ch;
        catalog::put_schema(d, ch);
        apply(std::move(ch));
        schema = d.id;
        return true;
    }
    if (m_schema_override)
    {
        schema = m_schema_override;
        return true;
    }
    // The temporary schema leads the search path for finding, never for making what is not temporary.
    for (const std::string& p : m_cx.search_path)
        if (const schema_desc* s = p == m_cx.temp_schema ? nullptr : m_cur->schema(p == "$user" ? m_cx.user : p))
        {
            schema = s->id;
            return may_create_in(*s, n.loc);
        }
    return fail("3F000", "no schema has been selected to create in", n.loc);
}

const relation_desc* ddl::lookup(const ast::qname& n, bool missing_ok, const char* what)
{
    const relation_desc* r = nullptr;
    if (n.parts.size() == 1)
        r = m_cur->resolve(n.parts[0], m_cx.search_path);
    else if (n.parts.size() == 2)
    {
        if (other_temp_schema(m_cx, n.parts[0]) && m_cur->schema(n.parts[0]) && !m_cx.superuser)
        {
            fail("0A000", "cannot access temporary tables of other sessions", n.loc);
            return nullptr;
        }
        if (const schema_desc* s = n.parts[0] == "pg_temp" ? m_cur->schema(m_cx.temp_schema) : m_cur->schema(n.parts[0]))
            r = m_cur->relation(s->id, n.parts[1]);
        else if (!missing_ok)
        {
            fail("3F000", "schema \"" + n.parts[0] + "\" does not exist", n.loc);
            return nullptr;
        }
    }
    if (!r && !missing_ok)
        fail("42P01", std::string(what) + " \"" + n.last() + "\" does not exist", n.loc);
    return r;
}

const index_desc* ddl::index_named(const ast::qname& n, const relation_desc*& owner) const
{
    oid schema = 0;
    if (n.parts.size() == 2)
        if (const schema_desc* sc = m_cur->schema(n.parts[0]))
            schema = sc->id;
    for (const auto& r : m_cur->relations())
        for (const index_desc& i : r->indexes)
            if (i.name == n.last() && (!schema || r->schema == schema))
            {
                owner = r.get();
                return &i;
            }
    return nullptr;
}

bool ddl::type_taken(oid schema, std::string_view name) const
{
    return m_cur->enum_type(schema, name) || m_cur->domain(schema, name) || m_cur->range_type(schema, name) ||
           m_cur->base_type(schema, name) || m_cur->relation(schema, name);
}

bool ddl::name_taken(oid schema, std::string_view name) const
{
    // Tables, views, sequences and indexes share one namespace per schema, as pg_class does.
    if (m_cur->relation(schema, name))
        return true;
    for (const auto& r : m_cur->relations())
        if (r->schema == schema)
            for (const index_desc& x : r->indexes)
                if (x.name == name)
                    return true;
    return false;
}

namespace
{

// The btree operator family of a type's default opclass, where its cross-type equalities live: integer_ops,
// float_ops, datetime_ops, text_ops (varchar's too); any other type is a family of its own.
type_oid btree_family(type_oid t)
{
    switch (t)
    {
    case types::int2: case types::int4: case types::int8: return types::int8;
    case types::float4: case types::float8: return types::float8;
    case types::date: case types::timestamp: case types::timestamptz: return types::timestamptz;
    case types::text: case types::varchar: case types::name: return types::text;
    default: return t;
    }
}

// The operator family of a type's default btree or hash class, by the name a refusal gives it.
std::string family_name(const catalog_view& cat, std::string_view am, type_oid t)
{
    if (const opclass_desc* c = cat.default_opclass(t, "btree"))
        return c->family;
    switch (t)
    {
    case types::int2: case types::int4: case types::int8: return "integer_ops";
    case types::float4: case types::float8: return "float_ops";
    case types::text: case types::varchar: case types::name: return "text_ops";
    case types::inet: case types::cidr: return "network_ops";
    case types::date: return am == "hash" ? "date_ops" : "datetime_ops";
    case types::timestamp: return am == "hash" ? "timestamp_ops" : "datetime_ops";
    case types::timestamptz: return am == "hash" ? "timestamptz_ops" : "datetime_ops";
    default: break;
    }
    const range_shape* r = range_of(t);
    if (r)
        return r->oid == t ? "range_ops" : "multirange_ops";
    const type_info* ti = type_of(t);
    if (ti && ti->cat == category::array)
        return "array_ops";
    if (cat.enum_type(t) || (ti && ti->cat == category::enumeration))
        return "enum_ops";
    if (ti && ti->cat == category::composite)
        return "record_ops";
    return format_type(t, -1) + "_ops";
}

// The first `n` bytes of `s`, less any UTF-8 character cut in two (pg_mbcliplen).
std::string clip(const std::string& s, size_t n)
{
    n = std::min(n, s.size());
    while (n > 0 && n < s.size() && (static_cast<unsigned char>(s[n]) & 0xc0) == 0x80)
        --n;
    return s.substr(0, n);
}

// Postgres' makeObjectName: name1_name2_label in at most 63 bytes, the longer of the two names cut first.
std::string object_name(const std::string& name1, const std::string& name2, const std::string& label)
{
    const size_t overhead = (name2.empty() ? 0 : 1) + (label.empty() ? 0 : label.size() + 1);
    size_t n1 = name1.size(), n2 = name2.size();
    const size_t avail = name_max - std::min(name_max, overhead);
    while (n1 + n2 > avail)
        (n1 > n2 ? n1 : n2)--;
    std::string s = clip(name1, n1);
    if (!name2.empty())
        s += "_" + clip(name2, n2);
    if (!label.empty())
        s += "_" + label;
    return s;
}

}   // namespace

std::string ddl::choose(oid schema, const std::string& name1, const std::string& name2, const std::string& suffix,
                        const relation_desc* r) const
{
    for (int n = 0;; ++n)
    {
        const std::string name = object_name(name1, name2, suffix + (n ? std::to_string(n) : ""));
        if (!name_taken(schema, name) &&
            (!r || std::none_of(r->indexes.begin(), r->indexes.end(), [&](const index_desc& i) { return i.name == name; })))
            return name;
    }
}

// Postgres' FigureIndexColname for an index expression's text: a function's name, a column's, else "expr".
static std::string index_column_name(std::string_view sql)
{
    size_t i = 0;
    while (i < sql.size() && sql[i] == '(')
        ++i;
    size_t j = i;
    while (j < sql.size() && (std::isalnum(static_cast<unsigned char>(sql[j])) || sql[j] == '_'))
        ++j;
    if (j == i || std::isdigit(static_cast<unsigned char>(sql[i])))
        return "expr";
    const std::string_view word = sql.substr(i, j - i);
    if (j < sql.size() && sql[j] == '(')
        return std::string(word);
    size_t k = j;
    while (k < sql.size() && sql[k] == ')')
        ++k;
    return k == sql.size() && k - j == i ? std::string(word) : "expr";
}

bool ddl::owner(const relation_desc& r)
{
    const char* what = r.k == relation_desc::kind::view                ? "view"
                       : r.k == relation_desc::kind::materialized_view ? "materialized view"
                       : r.k == relation_desc::kind::sequence          ? "sequence"
                                                                       : "table";
    return must_own(r.owner, what, r.name);
}

std::vector<int16_t> ddl::attnums(const relation_desc& r, const std::vector<std::string>& names, ast::loc_t loc,
                                  bool& ok, const char* missing)
{
    std::vector<int16_t> out;
    ok = true;
    for (const std::string& n : names)
    {
        const column_desc* c = r.column(n, m_cx.mysql);
        if (!c)
        {
            ok = fail("42703", "column \"" + n + "\" " + missing + " does not exist", loc);
            return out;
        }
        out.push_back(c->attnum);
    }
    return out;
}

bool ddl::column_type(const ast::type_name& t, type_ref& out, bool& serial, type_oid& serial_type, oid* domain)
{
    serial = false;
    if (domain)
        *domain = 0;
    if (t.name.parts.size() == 1 && t.array_dims == 0)
    {
        const std::string& n = t.name.parts[0];
        const type_oid st = n == "serial" || n == "serial4"       ? types::int4
                            : n == "bigserial" || n == "serial8"  ? types::int8
                            : n == "smallserial" || n == "serial2" ? types::int2
                                                                   : 0;
        if (st)
        {
            serial = true;
            serial_type = st;
            out = {st, -1};
            return true;
        }
    }
    oid array_domain = 0;
    if (!m_binder.type_of_name(t, out, domain, domain ? &array_domain : nullptr))
        return false;
    if (domain && array_domain)
        *domain = array_domain;   // an array of the domain: `out` is the base type's array
    return true;
}

bool ddl::check_default(const relation_desc& r, const column_desc& c, const std::string& sql, const ast::expr* e)
{
    auto rel = std::make_shared<relation_desc>(r);
    bound::expr_ptr b;
    bind_error be;
    if (e ? !bind_expression(*e, rel, m_cx, c.type, b, be, expression_kind::column_default)
          : !bind_expression(sql, rel, m_cx, c.type, b, be, expression_kind::column_default))
    {
        m_err = be;
        return false;
    }
    return true;
}

namespace
{
std::string default_text(const ast::expr& e, type_ref t, const catalog_view& cat);
}

// MySQL's ON UPDATE CURRENT_TIMESTAMP, which only its dialect writes, on a datetime or a timestamp.
bool ddl::on_update(const relation_desc& r, column_desc& c, const ast::expr& e, ast::loc_t loc)
{
    if (!m_cx.mysql)
        return fail("42601", "syntax error at or near \"ON\"", loc);
    if (c.type.oid != types::timestamp && c.type.oid != types::timestamptz)
        return fail("MY1294", "Invalid ON UPDATE clause for '" + c.name + "' column\nDETAIL:  HY000", loc);
    std::string sql = default_text(e, c.type, *m_cur);
    if (!check_default(r, c, sql, &e))
        return false;
    c.on_update_sql = std::move(sql);
    return true;
}

bool ddl::sequence_from(const ast::sequence_options& o, sequence_desc& d, bool alter, std::optional<int64_t>* restart)
{
    // init_params of Postgres' sequence.c: the options read, then each value set or defaulted in its order and checked.
    const ast::option *as_type = nullptr, *increment = nullptr, *start = nullptr, *restart_opt = nullptr,
                      *max_value = nullptr, *min_value = nullptr, *cache = nullptr, *cycle = nullptr;
    for (const ast::option& x : o.items)
    {
        const ast::option** slot = x.name == "as" ? &as_type : x.name == "increment" ? &increment
                                 : x.name == "start" ? &start : x.name == "restart" ? &restart_opt
                                 : x.name == "maxvalue" || x.name == "no maxvalue" ? &max_value
                                 : x.name == "minvalue" || x.name == "no minvalue" ? &min_value
                                 : x.name == "cache" ? &cache : x.name == "cycle" || x.name == "no cycle" ? &cycle : nullptr;
        if (slot)
        {
            if (*slot)
                return fail("42601", "conflicting or redundant options");
            *slot = &x;
        }
        else if (x.name == "sequence name")
            return fail("42601", "invalid sequence option SEQUENCE NAME");
        else if (x.name != "owned by")
            return fail("42601", "option \"" + x.name + "\" not recognized");
    }
    const auto num = [&](const ast::option& x, const char* what, int64_t& v) {
        char* end = nullptr;
        errno = 0;
        v = std::strtoll(x.value.c_str(), &end, 10);
        if (!end || *end != 0 || x.value.empty() || errno == ERANGE)
            return fail("22023", std::string(what) + " requires a numeric value");
        return true;
    };
    const auto type_min = [&] {
        return d.type.oid == types::int2 ? INT16_MIN : d.type.oid == types::int4 ? INT32_MIN : INT64_MIN;
    };
    const auto type_max = [&] {
        return d.type.oid == types::int2 ? INT16_MAX : d.type.oid == types::int4 ? INT32_MAX : INT64_MAX;
    };
    const auto type_name = [&] {
        return std::string(d.type.oid == types::int2 ? "smallint" : d.type.oid == types::int4 ? "integer" : "bigint");
    };
    bool reset_max = false, reset_min = false;
    if (as_type)
    {
        std::string n = as_type->value;
        if (n.rfind("pg_catalog.", 0) == 0)
            n = n.substr(11);
        const type_info* ti = type_by_name(n == "integer" || n == "int" ? "int4" : n == "smallint" ? "int2"
                                           : n == "bigint" ? "int8" : n);
        if (!ti)
            return fail("42704", "type \"" + n + "\" does not exist", as_type->loc);
        if (ti->oid != types::int2 && ti->oid != types::int4 && ti->oid != types::int8)
            return fail("22023", "sequence type must be smallint, integer, or bigint");
        // A bound at the old type's limit moves to the new type's.
        if (alter)
        {
            reset_max = d.max == type_max();
            reset_min = d.min == type_min();
        }
        d.type = {ti->oid, -1};
    }
    else if (!alter && d.type.oid != types::int2 && d.type.oid != types::int4)
        d.type = {types::int8, -1};
    if (increment)
    {
        if (!num(*increment, "INCREMENT", d.increment))
            return false;
        if (d.increment == 0)
            return fail("22023", "INCREMENT must not be zero");
    }
    else if (!alter)
        d.increment = 1;
    if (cycle)
        d.cycle = cycle->name == "cycle";
    else if (!alter)
        d.cycle = false;
    if (max_value && max_value->name == "maxvalue")
    {
        if (!num(*max_value, "MAXVALUE", d.max))
            return false;
    }
    else if (!alter || max_value || reset_max)
        d.max = d.increment > 0 || reset_max ? type_max() : -1;
    if (d.max < type_min() || d.max > type_max())
        return fail("22023", "MAXVALUE (" + std::to_string(d.max) + ") is out of range for sequence data type " + type_name());
    if (min_value && min_value->name == "minvalue")
    {
        if (!num(*min_value, "MINVALUE", d.min))
            return false;
    }
    else if (!alter || min_value || reset_min)
        d.min = d.increment < 0 || reset_min ? type_min() : 1;
    if (d.min < type_min() || d.min > type_max())
        return fail("22023", "MINVALUE (" + std::to_string(d.min) + ") is out of range for sequence data type " + type_name());
    if (d.min >= d.max)
        return fail("22023", "MINVALUE (" + std::to_string(d.min) + ") must be less than MAXVALUE (" +
                                 std::to_string(d.max) + ")");
    if (start)
    {
        if (!num(*start, "START", d.start))
            return false;
    }
    else if (!alter)
        d.start = d.increment > 0 ? d.min : d.max;
    if (d.start < d.min)
        return fail("22023", "START value (" + std::to_string(d.start) + ") cannot be less than MINVALUE (" +
                                 std::to_string(d.min) + ")");
    if (d.start > d.max)
        return fail("22023", "START value (" + std::to_string(d.start) + ") cannot be greater than MAXVALUE (" +
                                 std::to_string(d.max) + ")");
    if (restart_opt && restart)
    {
        int64_t v = d.start;
        if (restart_opt->k == ast::option::kind::number && !num(*restart_opt, "RESTART", v))
            return false;
        if (v < d.min)
            return fail("22023", "RESTART value (" + std::to_string(v) + ") cannot be less than MINVALUE (" +
                                     std::to_string(d.min) + ")");
        if (v > d.max)
            return fail("22023", "RESTART value (" + std::to_string(v) + ") cannot be greater than MAXVALUE (" +
                                     std::to_string(d.max) + ")");
        *restart = v;
    }
    if (cache)
    {
        if (!num(*cache, "CACHE", d.cache))
            return false;
        if (d.cache <= 0)
            return fail("22023", "CACHE (" + std::to_string(d.cache) + ") must be greater than zero");
    }
    else if (!alter)
        d.cache = 1;
    return true;
}
bool ddl::owned_sequence(relation_desc& r, column_desc& c, const ast::sequence_options* o, const sequence_desc* like)
{
    relation_desc s;
    s.k = relation_desc::kind::sequence;
    s.schema = r.schema;
    s.owner = r.owner;
    s.name = choose(r.schema, r.name, c.name, "seq");
    // SEQUENCE NAME [schema.]name, as pg_dump writes an identity's sequence; the rest are the sequence's own options.
    ast::sequence_options rest;
    for (const ast::option& x : o ? o->items : std::vector<ast::option>{})
    {
        if (x.name != "sequence name" || x.list.empty())
        {
            rest.items.push_back(x);
            continue;
        }
        if (x.list.size() > 2)
            return fail("0A000", "cross-database references are not implemented: " + x.list[0]);
        if (x.list.size() == 2)
        {
            const schema_desc* sc = m_cur->schema(x.list[0]);
            if (!sc)
                return fail("3F000", "schema \"" + x.list[0] + "\" does not exist");
            s.schema = sc->id;
        }
        s.name = x.list.back();
        if (name_taken(s.schema, s.name))
            return fail("42P07", "relation \"" + s.name + "\" already exists");
    }
    s.tree = m_env.create_tree();
    s.id = first_user_oid + s.tree;
    sequence_desc d;
    d.type = c.type;
    if (!sequence_from(rest, d, false, nullptr))
        return false;
    if (like)
        d = *like;
    d.owned_by_relation = r.id;
    d.owned_by_column = c.attnum;
    d.state = s.tree;
    s.sequence = d;
    put(s);
    c.default_sql = nextval_text(s.schema, s.name);
    return true;
}

// nextval of a sequence as a default keeps it, the name as regclassout writes it: quoted where it must be, so a
// mixed-case table's sequence is found again.
std::string ddl::nextval_text(oid schema, const std::string& name) const
{
    const schema_desc* sc = m_cur->schema(schema);
    const std::string q = sc && sc->name != "public" ? quote_identifier(sc->name) + "." + quote_identifier(name)
                                                    : quote_identifier(name);
    std::string lit;
    for (const char ch : q)
        lit += ch == '\'' ? std::string("''") : std::string(1, ch);
    return "nextval('" + lit + "'::regclass)";
}

// A sequence renamed or moved: the defaults that call nextval on it follow it, as Postgres' regclass constant (an
// oid) does.
void ddl::follow_sequence(const relation_desc& before, const relation_desc& after)
{
    const std::string from = nextval_text(before.schema, before.name), to = nextval_text(after.schema, after.name);
    for (const auto& rel : m_cur->relations())
    {
        if (rel->k != relation_desc::kind::table && rel->k != relation_desc::kind::partitioned)
            continue;
        relation_desc copy;
        bool changed = false;
        for (size_t i = 0; i < rel->columns.size(); ++i)
            if (rel->columns[i].default_sql == from)
            {
                if (!changed)
                    copy = *rel;
                changed = true;
                copy.columns[i].default_sql = to;
            }
        if (changed)
            put(copy);
    }
}

namespace
{

// A DEFAULT's text as Postgres keeps it: a string literal carries its column's type, as ruleutils prints the
// constant it was folded to ('x'::character varying, 'happy'::mood); a number or anything else stays as written.
std::string default_text(const ast::expr& e, type_ref t, const catalog_view& cat)
{
    if (e.kind == ast::expr_kind::constant && static_cast<const ast::constant&>(e).t == ast::constant::type::boolean)
        return static_cast<const ast::constant&>(e).value == "t" ? "true" : "false";
    if (e.kind != ast::expr_kind::constant || static_cast<const ast::constant&>(e).t != ast::constant::type::string)
        return ast::to_sql(e);
    switch (t.oid)
    {
    case types::int2:
    case types::int4:
    case types::int8:
    case types::float4:
    case types::float8:
    case types::numeric:
    case types::bool_:
    case types::unknown: return ast::to_sql(e);
    default: break;
    }
    std::string name;
    for (const enum_desc& en : cat.enums())
        if (en.id == t.oid || en.array_id == t.oid)
            name = en.name + (en.id == t.oid ? "" : "[]");
    if (name.empty())
        name = format_type(t.oid, -1);
    return ast::to_sql(e) + "::" + name;
}

}   // namespace

bool ddl::compression_of(const std::string& method, type_ref t, char& out, ast::loc_t loc)
{
    out = 0;
    if (method.empty() || method == "default")
        return true;
    // Only a value of variable length is ever compressed (Postgres' TypeIsToastable).
    if (const type_info* i = type_of(t.oid); !i || i->length > 0)
        return fail("0A000", "column data type " + format_type(t.oid, t.typmod) + " does not support compression", loc);
    if (method != "pglz" && method != "lz4")
        return fail("22023", "invalid compression method \"" + method + "\"", loc);
    out = method == "pglz" ? 'p' : 'l';
    return true;
}

bool ddl::add_column(relation_desc& r, const ast::column_def& cd, std::vector<ast::constraint>& table_constraints,
                     bool existing)
{
    if (r.column(cd.name, m_cx.mysql))
        return fail("42701", "column \"" + cd.name + "\" of relation \"" + r.name + "\" already exists", cd.loc);
    if (r.columns.size() >= 1600)
        return fail("54011", "tables can have at most 1600 columns");
    column_desc c;
    c.name = cd.name.substr(0, std::min(cd.name.size(), name_max));
    c.attnum = static_cast<int16_t>(r.columns.size() + 1);
    bool serial = false;
    type_oid st = 0;
    if (!column_type(cd.type, c.type, serial, st, &c.domain))
        return false;
    if (const domain_desc* d = c.domain ? m_cur->domain(c.domain) : nullptr)
        c.collation = d->collation;
    c.type.coll = collatable(c.type.oid) ? c.collation : 0;
    if (!compression_of(cd.compression, c.type, c.compression, cd.compression_loc))
        return false;
    // transformColumnDefinition: a column's NOT NULL, PRIMARY KEY, identity and serial agree on NO INHERIT.
    std::optional<bool> no_inherit;
    if (serial)
        no_inherit = false;
    for (const ast::constraint& k : cd.constraints)
        if (k.t == ast::constraint::type::not_null || k.t == ast::constraint::type::primary_key ||
            k.t == ast::constraint::type::identity)
        {
            const bool v = k.t == ast::constraint::type::not_null && k.no_inherit;
            if (no_inherit && *no_inherit != v)
                return fail("42601", "conflicting NO INHERIT declarations for not-null constraints on column \"" + c.name +
                                         "\"");
            no_inherit = v;
        }
    for (const ast::constraint& k : cd.constraints)
    {
        switch (k.t)
        {
        case ast::constraint::type::not_null:
            c.not_null = true;
            if (!k.name.empty() && !wish_not_null(r, c.attnum, k.name, false))
                return false;
            break;
        case ast::constraint::type::null:
            if (c.not_null)
                return fail("42601", "conflicting NULL/NOT NULL declarations for column \"" + c.name + "\" of table \"" +
                                         r.name + "\"", k.loc);
            break;
        case ast::constraint::type::default_: c.default_sql = default_text(*k.e, c.type, *m_cur); break;
        case ast::constraint::type::generated: c.generated_sql = ast::to_sql(*k.e); break;
        case ast::constraint::type::on_update:
            if (!on_update(r, c, *k.e, k.loc))
                return false;
            break;
        case ast::constraint::type::identity:
            c.ident = k.always ? column_desc::identity::always : column_desc::identity::by_default;
            c.not_null = true;
            break;
        case ast::constraint::type::collate:
            if (!column_collation(k.collation, c.type, c.collation))
                return false;
            c.type.coll = collatable(c.type.oid) ? c.collation : 0;
            break;
        default:
        {
            // A column's own PRIMARY KEY, UNIQUE, CHECK or REFERENCES is a table constraint over it.
            ast::constraint t;
            t.t = k.t;
            t.name = k.name;
            t.loc = k.loc;
            if (k.e)
                t.e = ast::expr_ptr(k.e.get());
            t.columns = {c.name};
            t.include = k.include;
            t.nulls_not_distinct = k.nulls_not_distinct;
            t.ref_table = k.ref_table;
            t.ref_columns = k.ref_columns;
            t.m = k.m;
            t.on_delete = k.on_delete;
            t.on_update = k.on_update;
            t.on_delete_columns = k.on_delete_columns;
            t.deferrable = k.deferrable;
            t.initially_deferred = k.initially_deferred;
            t.not_valid = k.not_valid;
            t.not_enforced = k.not_enforced;
            t.enforced_loc = k.enforced_loc;
            table_constraints.push_back(std::move(t));
        }
        }
    }
    if (c.ident != column_desc::identity::none && c.default_sql)
        return fail("42601", "both default and identity specified for column \"" + c.name + "\" of table \"" + r.name +
                                 "\"", cd.loc);
    if (serial && c.default_sql)
        return fail("42601", "multiple default values specified for column \"" + c.name + "\" of table \"" + r.name +
                                 "\"", cd.loc);
    if (serial || c.ident != column_desc::identity::none)
    {
        c.not_null = true;
        const ast::sequence_options* o = nullptr;
        for (const ast::constraint& k : cd.constraints)
            if (k.t == ast::constraint::type::identity)
                o = &k.identity;
        if (!owned_sequence(r, c, o))
            return false;
    }
    // The nextval default made here is not bound yet: the sequence is part of this same statement.
    const ast::expr* written = nullptr;
    for (const ast::constraint& k : cd.constraints)
        if (k.t == ast::constraint::type::default_)
            written = k.e.get();
    if (c.default_sql && !serial && c.ident == column_desc::identity::none &&
        !check_default(r, c, *c.default_sql, written))
        return false;
    if (existing)
    {
        // Rows stored before the column read its default when it is a constant (Postgres' attmissingval); a
        // sequence's numbers are given to each of them, as Postgres rewrites the table for them.
        if (serial || c.ident != column_desc::identity::none)
            m_out.column_fills.push_back({r.id, c.name});
        else if (c.default_sql)
        {
            auto rel = std::make_shared<relation_desc>(r);
            bound::expr_ptr e;
            bind_error be;
            if (!bind_expression(*c.default_sql, rel, m_cx, c.type, e, be, expression_kind::column_default))
            {
                m_err = be;
                return false;
            }
            if (e->k == bound::kind::constant)
            {
                // Kept in the type's own text form, as attmissingval holds it.
                const auto& k = static_cast<const bound::constant&>(*e);
                if (!k.null)
                {
                    arena a;
                    datum d{};
                    db_error de;
                    if (!from_text(c.type, k.text, a, d, de, m_cx.time_zone))
                        return fail(de.sqlstate.empty() ? "22P02" : de.sqlstate, de.message, cd.loc);
                    std::string text;
                    to_text(c.type, d, text, m_cx.time_zone);
                    c.missing_text = std::move(text);
                }
            }
            else
                m_out.column_fills.push_back({r.id, c.name});
        }
        if (c.not_null && !c.missing_text)
            m_out.validations.push_back({nullptr, ddl_effect::validation::kind::not_null, c.name});
        // Rows stored before a generated column compute it, as Postgres rewrites the table for it.
        if (c.generated_sql)
            m_out.column_fills.push_back({r.id, c.name});
    }
    if (no_inherit && !existing)
        m_nn_wishes[{r.id, c.attnum}].no_inherit = *no_inherit;
    r.columns.push_back(std::move(c));
    return true;
}

bool ddl::add_constraint(relation_desc& r, const ast::constraint& c, bool existing)
{
    bool ok = true;
    switch (c.t)
    {
    case ast::constraint::type::primary_key:
    case ast::constraint::type::unique:
    {
        const bool pk = c.t == ast::constraint::type::primary_key;
        if (pk && r.primary())
            return fail("42P16", "multiple primary keys for table \"" + r.name + "\" are not allowed", c.loc);
        if (c.not_enforced)
            return fail("42601", std::string(pk ? "PRIMARY KEY" : "UNIQUE") + " constraints cannot be marked NOT ENFORCED",
                        c.enforced_loc ? c.enforced_loc : c.loc);
        if (!c.using_index.empty())
            return fail("0A000", "USING INDEX is not supported yet", c.loc);
        index_desc x;
        x.columns = attnums(r, c.columns, c.loc, ok);
        if (!ok)
            return false;
        for (const int16_t a : x.columns)
            for (const column_desc& col : r.columns)
                if (col.attnum == a && !keyable(col.type.oid, {}, c.loc))
                    return false;
        x.include = attnums(r, c.include, c.loc, ok);
        if (!ok)
            return false;
        x.desc.assign(x.columns.size(), false);
        x.primary = pk;
        x.unique = true;
        x.nulls_not_distinct = c.nulls_not_distinct;
        // The INCLUDE columns are part of the chosen name, as ChooseIndexColumnNames takes them.
        std::string cols;
        for (const std::string& n : c.columns)
            cols += (cols.empty() ? "" : "_") + n;
        for (const std::string& n : c.include)
            cols += "_" + n;
        x.name = !c.name.empty() ? c.name : choose(r.schema, r.name, pk ? "" : cols, pk ? "pkey" : "key", &r);
        if (name_taken(r.schema, x.name) ||
            std::any_of(r.indexes.begin(), r.indexes.end(), [&](const index_desc& i) { return i.name == x.name; }))
            return fail("42P07", "relation \"" + x.name + "\" already exists", c.loc);
        if (constraint_named(r, x.name))
            return fail("42710", "constraint \"" + x.name + "\" for relation \"" + r.name + "\" already exists");
        if (pk && existing && r.k != relation_desc::kind::partitioned)
        {
            // The rows are kept by the new key in a tree of their own; the indexes, whose entries end with the
            // table's key, are made again over it.  The old trees go once the rows have moved.
            m_out.rewrites.push_back({nullptr, r.tree});
            m_out.dropped.push_back(r.tree);
            if (r.rowid_state)
                m_out.dropped.push_back(r.rowid_state);
            r.tree = m_env.create_tree();
            for (index_desc& ix : r.indexes)
            {
                m_out.dropped.push_back(ix.tree);
                ix.tree = m_env.create_tree();
                m_out.fills.push_back({nullptr, ix.id});
            }
        }
        if (pk)
        {
            // The table's rows are kept by their primary key: its tree is the table's own.
            x.tree = r.tree;
            x.id = m_env.new_oid();
            r.hidden_key = false;
            r.rowid_state = 0;
            for (const int16_t a : x.columns)
            {
                if (!existing && !wish_inherit(r, a, false, true))
                    return false;
                r.columns[static_cast<size_t>(a - 1)].not_null = true;
            }
            r.indexes.insert(r.indexes.begin(), x);
        }
        else
        {
            x.tree = m_env.create_tree();
            x.id = first_user_oid + x.tree;
            r.indexes.push_back(x);
            if (existing && r.k != relation_desc::kind::partitioned)
                m_out.fills.push_back({nullptr, x.id});
        }
        constraint_desc d;
        d.id = m_env.new_oid();
        d.name = x.name;
        d.k = pk ? constraint_desc::kind::primary : constraint_desc::kind::unique;
        d.columns = x.columns;
        d.index = x.id;
        d.deferrable = c.deferrable;
        d.initially_deferred = c.initially_deferred;
        r.constraints.push_back(d);
        return true;
    }
    case ast::constraint::type::check:
    {
        constraint_desc d;
        d.id = m_env.new_oid();
        d.k = constraint_desc::kind::check;
        d.check_sql = ast::to_sql(*c.e);
        d.name = c.name;
        if (!d.name.empty() && constraint_named(r, d.name))
        {
            // CREATE TABLE's two checks of a name meet in AddRelationNewConstraints, any other pair in the catalog.
            const bool both_checks = !existing && std::any_of(r.constraints.begin(), r.constraints.end(),
                                                              [&](const constraint_desc& x) {
                                                                  return x.name == d.name &&
                                                                         x.k == constraint_desc::kind::check;
                                                              });
            return fail("42710", both_checks ? "check constraint \"" + d.name + "\" already exists"
                                             : "constraint \"" + d.name + "\" for relation \"" + r.name +
                                                   "\" already exists");
        }
        auto rel = std::make_shared<relation_desc>(r);
        bound::expr_ptr e;
        bind_error be;
        if (!bind_expression(*c.e, rel, m_cx, type_ref{types::bool_, -1}, e, be, expression_kind::check))
        {
            m_err = be;
            return false;
        }
        // The columns it reads in the order they first appear, as Postgres' conkey: DROP COLUMN takes the check along.
        const std::function<void(const bound::expr&)> reads = [&](const bound::expr& x) {
            if (x.k == bound::kind::column)
                if (const auto& v = static_cast<const bound::column&>(x);
                    !v.levels_up && v.attno > 0 &&
                    std::find(d.columns.begin(), d.columns.end(), static_cast<int16_t>(v.attno)) == d.columns.end())
                    d.columns.push_back(static_cast<int16_t>(v.attno));
            detail::each_child(x, reads);
        };
        reads(*e);
        if (d.name.empty())
        {
            // AddRelationNewConstraints: the column's name when the check reads exactly one, numbered past the names
            // the table has.
            const std::string col = d.columns.size() == 1
                                        ? r.columns[static_cast<size_t>(d.columns[0] - 1)].name : std::string();
            d.name = object_name(r.name, col, "check");
            for (int n = 1; constraint_named(r, d.name); ++n)
                d.name = object_name(r.name, col, "check" + std::to_string(n));
        }
        d.enforced = !c.not_enforced;
        d.validated = !c.not_valid && d.enforced;
        r.constraints.push_back(d);
        if (existing && d.validated)
            m_out.validations.push_back({nullptr, ddl_effect::validation::kind::check, d.name});
        return true;
    }
    case ast::constraint::type::foreign_key:
    {
        constraint_desc d;
        d.id = m_env.new_oid();
        d.k = constraint_desc::kind::foreign;
        if (!c.name.empty() && constraint_named(r, c.name))
            return fail("42710", "constraint \"" + c.name + "\" for relation \"" + r.name + "\" already exists");
        for (const auto* names : {&c.columns, &c.ref_columns})
            for (const std::string& n : *names)
                if (n == "ctid" || n == "tableoid" || n == "xmin" || n == "xmax" || n == "cmin" || n == "cmax")
                    return fail("0A000", "system columns cannot be used in foreign keys");
        d.columns = attnums(r, c.columns, 0, ok, "referenced in foreign key constraint");
        if (!ok)
            return false;
        // The referenced table: this one when its name finds it, which an unqualified name does when this table's
        // schema is the first on the path to hold the name (the temporary schema first), as the lookup of a created
        // table finds it.
        const relation_desc* ref = nullptr;
        if (c.ref_table.last() == r.name && c.ref_table.parts.size() == 2)
        {
            const schema_desc* sc = c.ref_table.parts[0] == "pg_temp" ? m_cur->schema(m_cx.temp_schema)
                                                                       : m_cur->schema(c.ref_table.parts[0]);
            if (sc && sc->id == r.schema)
                ref = &r;
        }
        else if (c.ref_table.last() == r.name && c.ref_table.parts.size() == 1)
        {
            std::vector<std::string> path;
            if (!m_cx.temp_schema.empty())
                path.push_back(m_cx.temp_schema);
            path.insert(path.end(), m_cx.search_path.begin(), m_cx.search_path.end());
            for (const std::string& p : path)
                if (const schema_desc* sc = m_cur->schema(p))
                {
                    if (sc->id == r.schema)
                        ref = &r;
                    if (sc->id == r.schema || m_cur->relation(sc->id, r.name))
                        break;
                }
        }
        if (!ref)
        {
            // A missing referenced table is named without a position, as Postgres' table_openrv names it.
            ast::qname unplaced = c.ref_table;
            unplaced.loc = 0;
            ref = lookup(unplaced, false, "relation");
        }
        if (!ref)
            return false;
        if (ref->k != relation_desc::kind::table && ref->k != relation_desc::kind::partitioned)
            return fail("42809", "referenced relation \"" + ref->name + "\" is not a table", c.loc);
        // Neither side may outlive the other, as in Postgres: a read-only transaction then writes only temporary rows.
        if (r.temporary != ref->temporary)
            return fail("42P16", r.temporary ? "constraints on temporary tables may reference only temporary tables"
                                             : "constraints on permanent tables may reference only permanent tables");
        // ON DELETE SET NULL (a): each column one of the key's, as transformFkeyCheckAttrs requires.
        for (const std::string& n : c.on_delete_columns)
        {
            const column_desc* col = r.column(n, m_cx.mysql);
            if (!col)
                return fail("42703", "column \"" + n + "\" referenced in foreign key constraint does not exist", c.loc);
            if (std::find(d.columns.begin(), d.columns.end(), col->attnum) == d.columns.end())
                return fail("42P10", "column \"" + n + "\" referenced in ON DELETE SET action must be part of foreign key");
            if (std::find(d.set_columns.begin(), d.set_columns.end(), col->attnum) == d.set_columns.end())
                d.set_columns.push_back(col->attnum);
        }
        if (c.ref_columns.empty())
        {
            const index_desc* pk = ref->primary();
            if (!pk)
                return fail("42830", "there is no primary key for referenced table \"" + ref->name + "\"", c.loc);
            d.ref_columns = pk->columns;
        }
        else
        {
            d.ref_columns = attnums(*ref, c.ref_columns, 0, ok, "referenced in foreign key constraint");
            if (!ok)
                return false;
        }
        if (d.ref_columns.size() != d.columns.size())
            return fail("42830", "number of referencing and referenced columns for foreign key disagree", c.loc);
        const bool keyed = std::any_of(ref->indexes.begin(), ref->indexes.end(), [&](const index_desc& x) {
            return x.unique && !x.where_sql && x.columns.size() == d.ref_columns.size() &&
                   std::is_permutation(x.columns.begin(), x.columns.end(), d.ref_columns.begin());
        });
        if (!keyed && m_cx.mysql && !c.name.empty())
            return fail("MY6125", "Failed to add the foreign key constraint. Missing unique key for constraint '" +
                                      c.name + "' in the referenced table '" + ref->name + "'\nDETAIL:  HY000", c.loc);
        if (!keyed)
            return fail("42830", "there is no unique constraint matching given keys for referenced table \"" +
                                     ref->name + "\"", c.loc);
        std::string cols;
        for (const std::string& n : c.columns)
            cols += (cols.empty() ? "" : "_") + n;
        d.name = !c.name.empty() ? c.name : object_name(r.name, cols, "fkey");
        for (int n = 1; c.name.empty() && constraint_named(r, d.name); ++n)
            d.name = object_name(r.name, cols, "fkey" + std::to_string(n));
        // ATAddForeignKeyConstraint: the referenced key's btree family compares the two types, or the referencing
        // one is implicitly cast to the referenced one; and the engine must have the equality it probes with.
        for (size_t i = 0; i < d.columns.size(); ++i)
        {
            const column_desc& fc = r.columns[static_cast<size_t>(d.columns[i] - 1)];
            const column_desc& pc = ref->columns[static_cast<size_t>(d.ref_columns[i] - 1)];
            resolved res;
            db_error e;
            if (!(btree_family(fc.type.oid) == btree_family(pc.type.oid) ||
                  can_coerce(fc.type.oid, pc.type.oid, cast_context::implicit)) ||
                !resolve_operator("=", fc.type.oid, pc.type.oid, res, e))
            {
                fail("42804", "foreign key constraint \"" + d.name + "\" cannot be implemented");
                m_err.detail = "Key columns \"" + fc.name + "\" of the referencing table and \"" + pc.name +
                               "\" of the referenced table are of incompatible types: " +
                               format_type(fc.type.oid, -1) + " and " +
                               format_type(pc.type.oid, -1) + ".";
                return false;
            }
        }
        const auto action = [](ast::constraint::action a) {
            return a == ast::constraint::action::restrict    ? fk_action::restrict
                   : a == ast::constraint::action::cascade   ? fk_action::cascade
                   : a == ast::constraint::action::set_null  ? fk_action::set_null
                   : a == ast::constraint::action::set_default ? fk_action::set_default
                                                               : fk_action::no_action;
        };
        d.on_delete = action(c.on_delete);
        d.on_update = action(c.on_update);
        d.match_full = c.m == ast::constraint::match::full;
        if (c.m == ast::constraint::match::partial)
            return fail("0A000", "MATCH PARTIAL not yet implemented", c.loc);
        d.deferrable = c.deferrable;
        d.initially_deferred = c.initially_deferred;
        d.enforced = !c.not_enforced;
        d.validated = !c.not_valid && d.enforced;
        d.ref_relation = ref == &r ? r.id : ref->id;
        // A foreign key reads the table it references: REFERENCES on it, unless it is this table.
        if (ref != &r)
        {
            bind_error re;
            if (!check_relation_rights(m_cx, *ref, acl::references, re))
                return fail(re.sqlstate, re.message, c.loc);
        }
        r.constraints.push_back(d);
        if (existing && d.validated)
            m_out.validations.push_back({nullptr, ddl_effect::validation::kind::foreign, d.name});
        return true;
    }
    case ast::constraint::type::exclude:
    {
        // A GiST index whose parts' operators no two rows may all satisfy (Postgres' index_create from
        // ComputeIndexAttrs with the exclusion operators); btree's and hash's key their parts as btree_gist's scalars.
        const bool scalar_am = c.method == "btree" || c.method == "hash";
        if (c.method != "gist" && !scalar_am)
        {
            if (c.method == "gin" || c.method == "brin")
                return fail("0A000", "access method \"" + c.method + "\" does not support exclusion constraints", c.loc);
            if (c.method == "spgist")
                return fail("0A000", "access method \"spgist\" is not supported yet", c.loc);
            return fail("42704", "access method \"" + c.method + "\" does not exist", c.loc);
        }
        if (r.k == relation_desc::kind::partitioned)
            return fail("0A000", "EXCLUDE constraints on partitioned tables are not supported yet", c.loc);
        if (c.not_enforced)
            return fail("42601", "EXCLUDE constraints cannot be marked NOT ENFORCED", c.enforced_loc ? c.enforced_loc : c.loc);
        const bool hash_am = c.method == "hash";
        if (hash_am && c.exclude.size() > 1)
            return fail("0A000", "access method \"hash\" does not support multicolumn indexes", c.loc);
        if (hash_am && !c.include.empty())
            return fail("0A000", "access method \"hash\" does not support included columns", c.loc);
        index_desc x;
        x.method = "gist";
        if (scalar_am)
            x.am = c.method;
        const bool btree_gist = m_cx.catalog->extension("btree_gist") != nullptr;
        constraint_desc d;
        std::string cols;
        for (size_t i = 0; i < c.exclude.size(); ++i)
        {
            const ast::index_elem& e = c.exclude[i];
            const ast::loc_t at = e.loc ? e.loc : c.loc;
            type_oid part_type = 0;
            if (!e.column.empty())
            {
                const column_desc* col = r.column(e.column, m_cx.mysql);
                if (!col)
                    return fail("42703", "column \"" + e.column + "\" named in key does not exist", at);
                x.columns.push_back(col->attnum);
                x.exprs.emplace_back();
                cols += (cols.empty() ? "" : "_") + e.column;
                part_type = col->type.oid;
            }
            else
            {
                x.columns.push_back(0);
                x.exprs.push_back(ast::to_sql(*e.e));
                auto rel = std::make_shared<relation_desc>(r);
                bound::expr_ptr b;
                bind_error be;
                if (!bind_expression(*e.e, rel, m_cx, std::nullopt, b, be, expression_kind::index_expression))
                {
                    m_err = be;
                    return false;
                }
                cols += (cols.empty() ? "" : "_") + index_column_name(x.exprs.back());
                part_type = b->type.oid;
            }
            gin::opclass cls{};
            std::string state, msg;
            const std::string named = e.opclass.parts.empty() ? std::string() : e.opclass.last();
            if (scalar_am && !keyable(part_type, named, at))
                return false;
            // A built-in type has a btree class where it has an order, as no geometric type, json or xml does.
            if (scalar_am && !m_cur->base_type(part_type))
            {
                const type_info* ti = type_of(part_type);
                resolved lt;
                db_error le;
                if ((ti && ti->cat == category::geometric) || part_type == types::json || part_type == types::xml ||
                    !resolve_operator("<", part_type, part_type, lt, le))
                    return fail("42704", "data type " + format_type(part_type, -1) +
                                             " has no default operator class for access method \"" + c.method +
                                             "\"\nHINT:  You must specify an operator class for the index or define a "
                                             "default operator class for the data type.", at);
            }
            if (!gist::index_class(scalar_am ? c.method : "gist", named, part_type, format_type(part_type, -1),
                                   btree_gist, cls, state, msg))
                return fail(state, msg + (state == "42704" && named.empty()
                                              ? "\nHINT:  You must specify an operator class for the index or define a "
                                                "default operator class for the data type."
                                              : ""));
            // A class in Lua keeps a tree of its own (db_gist_tree.h): over one part, a column or an expression.
            if (cls == gin::opclass::lua_ops && c.exclude.size() != 1)
                return fail("0A000", "an index of operator class \"" + gist::class_name(cls, part_type) +
                                         "\" in Lua is over one column or expression", at);
            // btree takes an order, as Postgres' does, which an equality alone never reads.
            if (c.method != "btree" && e.d != ast::sort_by::dir::none)
                return fail("0A000", "access method \"" + c.method + "\" does not support ASC/DESC options", at);
            if (c.method != "btree" && e.n != ast::sort_by::nulls::none)
                return fail("0A000", "access method \"" + c.method + "\" does not support NULLS FIRST/LAST options", at);
            // The operator: over the part's type on both sides, its own commutator, one the class serves.
            const std::string& op = i < c.exclude_ops.size() ? c.exclude_ops[i] : std::string("=");
            // A class in Lua is over a type CREATE TYPE made, whose operators CREATE OPERATOR made.
            if (cls == gin::opclass::lua_ops)
            {
                const operator_desc* user = nullptr;
                for (const operator_desc& o : m_cur->operators())
                    if (o.name == op && o.left == part_type && o.right == part_type && o.function)
                        user = &o;
                const std::string type = format_type(part_type, -1);
                if (!user)
                    return fail("42883", "operator does not exist: " + type + " " + op + " " + type, at);
                const std::string sig = op + "(" + type + "," + type + ")";
                if (user->commutator != user->id)
                {
                    fail("42809", "operator " + sig + " is not commutative", at);
                    m_err.detail = "Only commutative operators can be used in exclusion constraints.";
                    return false;
                }
                const auto lua = gist_tree::class_of(part_type);
                if (!lua || !lua->strategy(op, false))
                {
                    fail("42809", "operator " + sig + " is not a member of operator family \"" +
                                      gist::class_name(cls, part_type) + "\"", at);
                    m_err.detail = "The exclusion operator must be related to the index operator class for the constraint.";
                    return false;
                }
                d.exclude_ops.push_back(user->id);
                d.exclude_names.push_back(op);
                x.desc.push_back(false);
                x.nulls_first.push_back(false);
                x.opclass.push_back(named);
                x.collation.push_back(std::string());
                continue;
            }
            resolved res;
            db_error re;
            if (!resolve_operator(op, part_type, part_type, res, re) || !res.func)
                return fail(re.sqlstate.empty() ? "42883" : re.sqlstate, re.message, at);
            const operator_info* info = nullptr;
            // The declared operator: its function's, with argument types the part's type is (a range as anyrange).
            const auto takes = [&](type_oid declared) {
                const range_shape* rs = range_of(part_type);
                return declared == part_type || (declared == types::anyrange && rs && rs->oid == part_type) ||
                       (declared == types::anymultirange && rs && rs->oid != part_type);
            };
            for (const operator_info& o : operators())
                if (o.name == op && o.func == res.func->oid && takes(o.left) && takes(o.right))
                    info = &o;
            const pg_operator_row* row = info ? pg_operator_of(info->name, info->left, info->right) : nullptr;
            const std::string sig = op + "(" + format_type(info ? info->left : part_type, -1) + "," +
                                    format_type(info ? info->right : part_type, -1) + ")";
            if (!info || !row || info->commutator != info->name)
            {
                fail("42809", "operator " + sig + " is not commutative", at);
                m_err.detail = "Only commutative operators can be used in exclusion constraints.";
                return false;
            }
            if (!gist::operator_serves(cls, op))
            {
                fail("42809", "operator " + sig + " is not a member of operator family \"" +
                                  (scalar_am ? family_name(*m_cur, c.method, part_type) : gist::class_name(cls, part_type)) +
                                  "\"", at);
                m_err.detail = "The exclusion operator must be related to the index operator class for the constraint.";
                return false;
            }
            d.exclude_ops.push_back(row->oid);
            d.exclude_names.push_back(op);
            x.desc.push_back(e.d == ast::sort_by::dir::desc);
            x.nulls_first.push_back(e.n == ast::sort_by::nulls::none ? x.desc.back() : e.n == ast::sort_by::nulls::first);
            x.opclass.push_back(named);
            x.collation.push_back(e.collation.parts.empty() ? std::string() : e.collation.last());
        }
        bool found = true;
        x.include = attnums(r, c.include, c.loc, found);
        if (!found)
            return false;
        for (const std::string& n : c.include)
            cols += (cols.empty() ? "" : "_") + n;
        for (const ast::option& o : c.with)
            if (hash_am && o.name != "fillfactor")
                return fail("22023", "unrecognized parameter \"" + o.name + "\"", o.loc);
        if (scalar_am ? !index_options(c.with, x.options) : !gin_options(c.with, x.options, true))
            return false;
        if (c.e)
        {
            x.where_sql = ast::to_sql(*c.e);
            auto rel = std::make_shared<relation_desc>(r);
            bound::expr_ptr b;
            bind_error be;
            if (!bind_expression(*c.e, rel, m_cx, type_ref{types::bool_, -1}, b, be, expression_kind::index_predicate))
            {
                m_err = be;
                return false;
            }
        }
        x.name = !c.name.empty() ? c.name : choose(r.schema, r.name, cols, "excl", &r);
        if (name_taken(r.schema, x.name) ||
            std::any_of(r.indexes.begin(), r.indexes.end(), [&](const index_desc& i) { return i.name == x.name; }))
            return fail("42P07", "relation \"" + x.name + "\" already exists", c.loc);
        if (constraint_named(r, x.name))
            return fail("42710", "constraint \"" + x.name + "\" for relation \"" + r.name + "\" already exists");
        x.tree = m_env.create_tree();
        x.id = first_user_oid + x.tree;
        r.indexes.push_back(x);
        d.id = m_env.new_oid();
        d.name = x.name;
        d.k = constraint_desc::kind::exclusion;
        d.columns = x.columns;
        d.index = x.id;
        d.deferrable = c.deferrable;
        d.initially_deferred = c.initially_deferred;
        r.constraints.push_back(d);
        if (existing)
        {
            m_out.fills.push_back({nullptr, x.id});
            m_out.validations.push_back({nullptr, ddl_effect::validation::kind::exclusion, d.name});
        }
        return true;
    }
    case ast::constraint::type::not_null:
    {
        bool found = true;
        const auto at = attnums(r, c.columns, c.loc, found);
        if (!found)
            return false;
        for (const int16_t a : at)
        {
            column_desc& col = r.columns[static_cast<size_t>(a - 1)];
            // A column that has its constraint already keeps it; another name for it is refused.
            const auto has = std::find_if(r.constraints.begin(), r.constraints.end(), [&](const constraint_desc& k) {
                return k.k == constraint_desc::kind::not_null && !k.columns.empty() && k.columns[0] == a;
            });
            if (has != r.constraints.end())
            {
                if (!c.name.empty() && c.name != has->name)
                {
                    fail("55000", "cannot create not-null constraint \"" + c.name + "\" on column \"" + col.name +
                                      "\" of table \"" + r.name + "\"");
                    m_err.detail = "A not-null constraint named \"" + has->name + "\" already exists for this column.";
                    return false;
                }
                continue;
            }
            if (!c.name.empty() &&
                std::any_of(r.constraints.begin(), r.constraints.end(), [&](const constraint_desc& k) { return k.name == c.name; }))
                return fail("42710", "constraint \"" + c.name + "\" for relation \"" + r.name + "\" already exists");
            if (!existing && !wish_inherit(r, a, c.no_inherit, true))
                return false;
            if (!wish_not_null(r, a, c.name, existing && c.not_valid))
                return false;
            if (existing && !col.not_null && !c.not_valid)
                m_out.validations.push_back({nullptr, ddl_effect::validation::kind::not_null, col.name});
            col.not_null = true;
        }
        return true;
    }
    default:
        return fail("42601", "this constraint cannot be a table constraint", c.loc);
    }
}

bool ddl::constraint_named(const relation_desc& r, const std::string& name, int16_t except) const
{
    for (const constraint_desc& k : r.constraints)
        if (k.name == name && !(except && k.k == constraint_desc::kind::not_null && !k.columns.empty() &&
                                k.columns[0] == except))
            return true;
    for (const auto& [key, w] : m_nn_wishes)
        if (key.first == r.id && key.second != except && w.name == name)
            return true;
    return false;
}

bool ddl::wish_not_null(const relation_desc& r, int16_t attnum, const std::string& name, bool not_valid)
{
    if (!name.empty() && constraint_named(r, name, attnum))
        return fail("42710", "constraint \"" + name + "\" for relation \"" + r.name + "\" already exists");
    nn_wish& w = m_nn_wishes[{r.id, attnum}];
    if (!name.empty())
    {
        if (!w.name.empty() && w.name != name)
            return fail("42601", "conflicting not-null constraint names \"" + w.name + "\" and \"" + name + "\"");
        w.name = name;
    }
    w.not_valid = w.not_valid || not_valid;
    return true;
}

bool ddl::wish_inherit(const relation_desc& r, int16_t attnum, bool no_inherit, bool table_level)
{
    nn_wish& w = m_nn_wishes[{r.id, attnum}];
    if (w.no_inherit >= 0 && w.no_inherit != no_inherit)
        return fail("42601", std::string(table_level ? "conflicting NO INHERIT declaration for not-null constraint"
                                                     : "conflicting NO INHERIT declarations for not-null constraints") +
                                 " on column \"" + r.columns[static_cast<size_t>(attnum - 1)].name + "\"");
    w.no_inherit = no_inherit;
    return true;
}

void ddl::sync_not_null(relation_desc& r)
{
    std::erase_if(r.constraints, [&](const constraint_desc& k) {
        if (k.k != constraint_desc::kind::not_null)
            return false;
        const int16_t a = k.columns.empty() ? 0 : k.columns[0];
        return a < 1 || static_cast<size_t>(a) > r.columns.size() || r.columns[static_cast<size_t>(a - 1)].dropped ||
               !r.columns[static_cast<size_t>(a - 1)].not_null;
    });
    for (const column_desc& c : r.columns)
    {
        if (c.dropped || !c.not_null ||
            std::any_of(r.constraints.begin(), r.constraints.end(), [&](const constraint_desc& k) {
                return k.k == constraint_desc::kind::not_null && !k.columns.empty() && k.columns[0] == c.attnum;
            }))
            continue;
        constraint_desc d;
        d.id = m_env.new_oid();
        d.k = constraint_desc::kind::not_null;
        d.columns = {c.attnum};
        const auto w = m_nn_wishes.find({r.id, c.attnum});
        // A partition's takes its table's name for the column, as MergeAttributes inherits it.
        const relation_desc* up = r.partition_of ? m_cur->relation(r.partition_of) : nullptr;
        const constraint_desc* from = nullptr;
        if (up)
            for (const constraint_desc& k : up->constraints)
                if (k.k == constraint_desc::kind::not_null && !k.columns.empty() && k.columns[0] >= 1 &&
                    static_cast<size_t>(k.columns[0]) <= up->columns.size() &&
                    up->columns[static_cast<size_t>(k.columns[0] - 1)].name == c.name)
                    from = &k;
        if (w != m_nn_wishes.end() && !w->second.name.empty())
            d.name = w->second.name;
        else if (from && std::none_of(r.constraints.begin(), r.constraints.end(),
                                      [&](const constraint_desc& x) { return x.name == from->name; }))
            d.name = from->name;
        else
        {
            // ChooseConstraintName: <table>_<column>_not_null, cut to fit, numbered past the table's names.
            d.name = object_name(r.name, c.name, "not_null");
            for (int n = 1; std::any_of(r.constraints.begin(), r.constraints.end(),
                                        [&](const constraint_desc& x) { return x.name == d.name; });
                 ++n)
                d.name = object_name(r.name, c.name, "not_null" + std::to_string(n));
        }
        d.validated = !(w != m_nn_wishes.end() && w->second.not_valid);
        r.constraints.push_back(std::move(d));
    }
}

bool ddl::like_table(relation_desc& r, const ast::qname& src, const std::string& how,
                     std::vector<ast::constraint>& table_constraints, like_rest& rest)
{
    const relation_desc* t = lookup(src, false, "relation");
    if (!t)
        return false;
    if (t->k == relation_desc::kind::sequence)
    {
        fail("42809", "relation \"" + t->name + "\" is invalid in LIKE clause", src.loc);
        m_err.detail = "This operation is not supported for sequences.";
        return false;
    }
    // INCLUDING and EXCLUDING apply in their order, the last one naming an option winning.
    bool defaults = false, constraints = false, generated = false, identity = false, indexes = false,
         comments = false;
    for (size_t i = 0; i < how.size();)
    {
        const size_t sp = how.find(' ', i);
        const size_t end = std::min(how.find(' ', sp + 1), how.size());
        const bool on = how.compare(i, sp - i, "including") == 0;
        const std::string_view what(how.data() + sp + 1, end - sp - 1);
        if (what == "all")
            defaults = constraints = generated = identity = indexes = comments = on;
        else if (what == "defaults")
            defaults = on;
        else if (what == "constraints")
            constraints = on;
        else if (what == "generated")
            generated = on;
        else if (what == "identity")
            identity = on;
        else if (what == "indexes")
            indexes = on;
        else if (what == "comments")
            comments = on;
        i = end + 1;
    }
    // A source attnum's place in `r`, by name, for its indexes and comments.
    std::vector<int16_t> at(t->columns.size() + 1, 0);
    for (const column_desc& sc : t->columns)
    {
        if (sc.dropped)
            continue;
        if (r.column(sc.name, m_cx.mysql))
            return fail("42701", "column \"" + sc.name + "\" specified more than once");
        if (r.columns.size() >= 1600)
            return fail("54011", "tables can have at most 1600 columns");
        column_desc c;
        c.name = sc.name;
        c.attnum = static_cast<int16_t>(r.columns.size() + 1);
        c.type = sc.type;
        c.not_null = sc.not_null;
        c.collation = sc.collation;
        if (defaults && sc.default_sql && sc.ident == column_desc::identity::none)
            c.default_sql = sc.default_sql;
        if (generated && sc.generated_sql)
            c.generated_sql = sc.generated_sql;
        if (defaults)
            c.on_update_sql = sc.on_update_sql;
        if (identity && sc.ident != column_desc::identity::none)
        {
            c.ident = sc.ident;
            const sequence_desc* from = nullptr;
            for (const auto& q : m_cur->relations())
                if (q->sequence && q->sequence->owned_by_relation == t->id && q->sequence->owned_by_column == sc.attnum)
                    from = &*q->sequence;
            if (!owned_sequence(r, c, nullptr, from))
                return false;
        }
        at[static_cast<size_t>(sc.attnum)] = c.attnum;
        // The not-null constraint comes with its name, as LIKE copies it.
        if (c.not_null)
            for (const constraint_desc& k : t->constraints)
                if (k.k == constraint_desc::kind::not_null && !k.columns.empty() && k.columns[0] == sc.attnum &&
                    !wish_not_null(r, c.attnum, k.name, false))
                    return false;
        r.columns.push_back(std::move(c));
        if (comments)
            for (const comment_desc* cd : m_cur->comments(t->id))
                if (cd->sub == sc.attnum)
                    rest.comments.emplace_back(at[static_cast<size_t>(sc.attnum)], cd->text);
    }
    if (constraints)
        for (const constraint_desc& k : t->constraints)
            if (k.k == constraint_desc::kind::check)
            {
                constraint_desc d = k;
                d.id = m_env.new_oid();
                for (int16_t& a : d.columns)
                    a = at[static_cast<size_t>(a)];
                r.constraints.push_back(std::move(d));
            }
    if (!indexes)
        return true;
    const auto name_of = [&](int16_t a) { return t->columns[static_cast<size_t>(a - 1)].name; };
    for (const index_desc& x : t->indexes)
    {
        // An index made by PRIMARY KEY or UNIQUE comes back as that constraint, with a name chosen for `r`.
        const auto made_by = std::find_if(t->constraints.begin(), t->constraints.end(), [&](const constraint_desc& k) {
            return k.index == x.id && (k.k == constraint_desc::kind::primary || k.k == constraint_desc::kind::unique);
        });
        const bool constraint = made_by != t->constraints.end();
        if (constraint || x.primary)
        {
            ast::constraint k;
            if (constraint)
            {
                k.deferrable = made_by->deferrable;
                k.initially_deferred = made_by->initially_deferred;
            }
            k.t = x.primary ? ast::constraint::type::primary_key : ast::constraint::type::unique;
            for (const int16_t a : x.columns)
                k.columns.push_back(name_of(a));
            for (const int16_t a : x.include)
                k.include.push_back(name_of(a));
            k.nulls_not_distinct = x.nulls_not_distinct;
            table_constraints.push_back(std::move(k));
            continue;
        }
        index_desc y = x;
        std::string cols;
        for (size_t i = 0; i < y.columns.size(); ++i)
        {
            cols += (cols.empty() ? "" : "_") + (y.columns[i] ? name_of(y.columns[i]) : index_column_name(y.exprs[i]));
            if (y.columns[i])
                y.columns[i] = at[static_cast<size_t>(y.columns[i])];
        }
        for (int16_t& a : y.include)
            a = at[static_cast<size_t>(a)];
        y.name = cols;
        y.parent = 0;
        rest.indexes.push_back(std::move(y));
    }
    return true;
}

bool ddl::create_table(const ast::create_table_statement& s)
{
    m_out.tag = "CREATE TABLE";
    if (s.as_query || s.as_execute)
        return fail("0A000", "CREATE TABLE AS is not supported yet", s.loc);
    if (!s.inherits.empty())
        return fail("0A000", "INHERITS is not supported", s.loc);
    relation_desc r;
    bool temp = s.p == ast::create_table_statement::persistence::temp;
    if (!creation_schema(s.name, r.schema, r.name, temp))
        return false;
    using oc = ast::create_table_statement::on_commit;
    if (s.commit != oc::none && !temp)
        return fail("42P16", "ON COMMIT can only be used on temporary tables", s.loc);
    if (name_taken(r.schema, r.name))
    {
        if (s.if_not_exists)
        {
            notice("relation \"" + r.name + "\" already exists, skipping");
            m_out.view = m_cur;
            return true;
        }
        return fail("42P07", "relation \"" + r.name + "\" already exists", s.name.loc);
    }
    const relation_desc* parent = nullptr;
    if (!s.partition_of.parts.empty())
    {
        parent = lookup(s.partition_of, false, "relation");
        if (!parent)
            return false;
        if (parent->k != relation_desc::kind::partitioned)
            return fail("42809", "\"" + parent->name + "\" is not partitioned", s.partition_of.loc);
        if (parent->temporary && !temp)
            return fail("42P16", "cannot create a permanent relation as partition of temporary relation \"" +
                                     parent->name + "\"", s.loc);
        if (!parent->temporary && temp)
            return fail("42P16", "cannot create a temporary relation as partition of permanent relation \"" +
                                     parent->name + "\"", s.loc);
    }
    r.owner = m_cx.user;
    r.temporary = temp;
    if (!s.partition_by.empty())
    {
        // A partitioned table keeps no rows: no tree, its OID one of its own.
        r.k = relation_desc::kind::partitioned;
        r.id = m_env.new_oid();
    }
    else
    {
        r.k = relation_desc::kind::table;
        r.tree = m_env.create_tree();
        r.id = first_user_oid + r.tree;
    }
    // Never analyzed, as Postgres 14 marks reltuples: the planner's defaults, not "no rows".
    r.rows = -1;
    if (s.commit == oc::drop || s.commit == oc::delete_rows)
        m_out.on_commits.push_back({r.id, s.commit == oc::drop});
    std::vector<ast::constraint> table_constraints;
    like_rest rest;
    // A column's own constraints borrow its expressions; they are given back, not freed, below.
    const auto give_back = [&] {
        for (auto& t : table_constraints)
        {
            ast::expr* given_back = t.e.release();
            (void)given_back;
        }
    };
    // A partition takes its parent's columns, defaults, constraints and indexes; its own list only adds to them.
    if (parent)
    {
        if (!like_table(r, s.partition_of, "including defaults including constraints including indexes including generated",
                        table_constraints, rest) ||
            !partition_column_options(r, s, table_constraints))
        {
            give_back();
            return false;
        }
    }
    // LIKE's columns go in where the clause stands among the table's own.
    for (size_t i = 0; !parent && i <= s.columns.size(); ++i)
    {
        for (size_t l = 0; l < s.like.size(); ++l)
            if (s.like_at[l] == i && !like_table(r, s.like[l].first, s.like[l].second, table_constraints, rest))
            {
                give_back();
                return false;
            }
        if (i < s.columns.size() && !add_column(r, s.columns[i], table_constraints, false))
        {
            give_back();
            return false;
        }
    }
    // A generation expression may read any column of the table, so it binds once they are all there.
    for (const column_desc& c : r.columns)
        if (c.generated_sql)
        {
            const ast::expr* written = nullptr;
            for (const ast::column_def& cd : s.columns)
                for (const ast::constraint& k : cd.constraints)
                    if (cd.name == c.name && k.t == ast::constraint::type::generated)
                        written = k.e.get();
            auto rel = std::make_shared<relation_desc>(r);
            bound::expr_ptr e;
            bind_error be;
            if (written ? !bind_expression(*written, rel, m_cx, c.type, e, be, expression_kind::generated)
                        : !bind_expression(*c.generated_sql, rel, m_cx, c.type, e, be, expression_kind::generated))
            {
                m_err = be;
                give_back();
                return false;
            }
        }
    bool ok = true;
    // PRIMARY KEY first, so the table's tree is keyed before the other constraints look at it.
    // Postgres' transformIndexConstraints: a UNIQUE or PRIMARY KEY equal to one made before it makes no index of its own.
    const auto redundant = [&](const ast::constraint& c) {
        if (c.t != ast::constraint::type::unique && c.t != ast::constraint::type::primary_key)
            return false;
        bool found_cols = true, found_inc = true;
        const auto cols = attnums(r, c.columns, c.loc, found_cols);
        const auto inc = attnums(r, c.include, c.loc, found_inc);
        // A column that is not there is add_constraint's to report.
        m_err = {};
        if (!found_cols || !found_inc)
            return false;
        for (const index_desc& x : r.indexes)
        {
            const auto k = std::find_if(r.constraints.begin(), r.constraints.end(),
                                        [&](const constraint_desc& d) { return d.index == x.id; });
            if (k != r.constraints.end() && x.columns == cols && x.include == inc &&
                x.nulls_not_distinct == c.nulls_not_distinct && k->deferrable == c.deferrable &&
                k->initially_deferred == c.initially_deferred)
                return true;
        }
        return false;
    };
    const auto deferred = [&](const ast::constraint& c) {
        return m_deferred_fks && c.t == ast::constraint::type::foreign_key && !c.e;
    };
    const auto each = [&](bool primary) {
        for (ast::constraint& c : table_constraints)
            if ((c.t == ast::constraint::type::primary_key) == primary && ok && !redundant(c))
            {
                if (deferred(c))
                    m_deferred_fks->push_back({r.id, std::move(c), nullptr});
                else
                    ok = add_constraint(r, c, false);
            }
        for (const ast::constraint& c : s.constraints)
            if ((c.t == ast::constraint::type::primary_key) == primary && ok && !redundant(c))
            {
                if (deferred(c))
                    m_deferred_fks->push_back({r.id, std::nullopt, &c});
                else
                    ok = add_constraint(r, c, false);
            }
    };
    if (r.k == relation_desc::kind::partitioned && !partition_key_of(r, s))
    {
        give_back();
        return false;
    }
    each(true);
    if (ok && !r.primary())
    {
        // Without a primary key the rows are kept by a hidden row id, given out from a tree of its own; a
        // partitioned table's are its partitions'.
        r.hidden_key = true;
        if (r.k != relation_desc::kind::partitioned)
            r.rowid_state = m_env.create_tree();
    }
    if (ok)
        each(false);
    give_back();
    if (!ok)
        return false;
    for (index_desc& x : rest.indexes)
    {
        x.name = choose(r.schema, r.name, x.name, "idx", &r);
        x.tree = m_env.create_tree();
        x.id = first_user_oid + x.tree;
        r.indexes.push_back(std::move(x));
    }
    if (r.k == relation_desc::kind::partitioned && !unique_covers_key(r))
        return false;
    if (parent)
    {
        if (!partition_bound_of(*parent, s.bound, r.bound))
            return false;
        r.partition_of = parent->id;
        link_indexes(r, *parent);
        inherit_identity(r, *parent);
        std::string code, message, detail;
        if (!bound_fits(*m_cur, *parent, r.bound, r.id, r.name, m_cx.time_zone, code, message, detail))
        {
            fail(code, message, s.bound.loc);
            m_err.detail = detail;
            return false;
        }
        if (!default_keeps_none(*parent, r.bound, r.id))
            return false;
        place_leaf(r, *parent);
    }
    put(r);
    if (!rest.comments.empty())
    {
        std::vector<catalog_change> ch;
        for (auto& [a, text] : rest.comments)
            catalog::put_comment({r.id, a, std::move(text)}, ch);
        apply(std::move(ch));
    }
    m_out.view = m_cur;
    return true;
}

// A GIN index's WITH options, as reloptions keeps them: fastupdate and gin_pending_list_limit (64 and up).
bool ddl::gin_options(const std::vector<ast::option>& with, std::vector<std::string>& out, bool gist)
{
    for (const ast::option& o : with)
    {
        if (gist && o.name == "fillfactor")
        {
            int64_t v = 0;
            const auto [p, ec] = std::from_chars(o.value.data(), o.value.data() + o.value.size(), v);
            if (o.k != ast::option::kind::number || ec != std::errc{} || p != o.value.data() + o.value.size())
                return fail("22023", "invalid value for integer option \"fillfactor\": " + o.value, o.loc);
            if (v < 10 || v > 100)
                return fail("22023", "value " + o.value + " out of bounds for option \"fillfactor\"\n"
                                     "DETAIL:  Valid values are between \"10\" and \"100\".", o.loc);
        }
        else if (gist && o.name == "buffering")
        {
            if (o.value != "on" && o.value != "off" && o.value != "auto")
                return fail("22023", "invalid value for enum option \"buffering\": " + o.value +
                                         "\nDETAIL:  Valid values are \"on\", \"off\", and \"auto\".", o.loc);
        }
        else if (gist)
            return fail("22023", "unrecognized parameter \"" + o.name + "\"", o.loc);
        else if (o.name == "fastupdate")
        {
            static constexpr std::string_view words[] = {"on", "off", "true", "false", "yes", "no", "1", "0", "t", "f"};
            if (o.k != ast::option::kind::none &&
                std::find(std::begin(words), std::end(words), o.value) == std::end(words))
                return fail("22023", "invalid value for boolean option \"fastupdate\": " + o.value, o.loc);
        }
        else if (o.name == "gin_pending_list_limit")
        {
            int64_t v = 0;
            const auto [p, ec] = std::from_chars(o.value.data(), o.value.data() + o.value.size(), v);
            if (o.k != ast::option::kind::number || ec != std::errc{} || p != o.value.data() + o.value.size())
                return fail("22023", "invalid value for integer option \"gin_pending_list_limit\": " + o.value, o.loc);
            if (v < 64 || v > 2147483647)
                return fail("22023", "value " + o.value + " out of bounds for option \"gin_pending_list_limit\"\n"
                                     "DETAIL:  Valid values are between \"64\" and \"2147483647\".", o.loc);
        }
        else
            return fail("22023", "unrecognized parameter \"" + o.name + "\"", o.loc);
        out.push_back(o.name + "=" + (o.k == ast::option::kind::none ? std::string("true") : o.value));
    }
    return true;
}

bool ddl::partition_key_of(relation_desc& r, const ast::create_table_statement& s)
{
    partition_key k;
    std::string strategy = s.partition_strategy;
    for (char& ch : strategy)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    if (strategy == "range")
        k.strategy = 'r';
    else if (strategy == "list")
        k.strategy = 'l';
    else if (strategy == "hash")
        k.strategy = 'h';
    else
        return fail("22023", "unrecognized partitioning strategy \"" + s.partition_strategy + "\"", s.partition_loc);
    if (k.strategy == 'l' && s.partition_key.size() != 1)
        return fail("42P16", "cannot use \"list\" partition strategy with more than one column", s.partition_loc);
    if (s.partition_key.size() > 32)
        return fail("54011", "cannot partition using more than 32 columns", s.partition_loc);
    for (const ast::index_elem& e : s.partition_key)
    {
        // A column in parentheses is the column, as ComputePartitionAttrs takes a plain Var.
        std::string name = e.column;
        if (name.empty() && e.e && e.e->kind == ast::expr_kind::column &&
            static_cast<const ast::column_ref&>(*e.e).fields.size() == 1 &&
            r.column(static_cast<const ast::column_ref&>(*e.e).fields[0]))
            name = static_cast<const ast::column_ref&>(*e.e).fields[0];
        const column_desc* c = nullptr;
        type_ref type;
        if (name.empty())
        {
            // An expression over the table's columns: immutable, reading a column, none of them generated or system.
            auto rel = std::make_shared<relation_desc>(r);
            bind_context cx = m_cx;
            std::vector<int16_t> reads;
            cx.on_column = [&](const ast::column_ref&, const relation_desc&, int16_t a) { reads.push_back(a); };
            bound::expr_ptr b;
            bind_error be;
            if (!bind_expression(*e.e, rel, cx, std::nullopt, b, be, expression_kind::partition_key))
            {
                m_err = be;
                return false;
            }
            if (reads.empty())
                return fail("42P17", "cannot use constant expression as partition key", s.partition_loc);
            for (const int16_t a : reads)
                if (const column_desc* g = a > 0 && static_cast<size_t>(a) <= r.columns.size()
                                               ? &r.columns[static_cast<size_t>(a - 1)]
                                               : nullptr;
                    g && g->generated_sql)
                {
                    fail("42P17", "cannot use generated column in partition key", s.partition_loc);
                    m_err.detail = "Column \"" + g->name + "\" is a generated column.";
                    return false;
                }
            type = b->type;
            k.exprs.push_back(ast::to_sql(*e.e));
            k.expr_types.push_back(type);
            for (const int16_t a : reads)
                if (std::find(k.expr_columns.begin(), k.expr_columns.end(), a) == k.expr_columns.end())
                    k.expr_columns.push_back(a);
        }
        else
        {
            c = r.column(name);
            if (!c || c->dropped)
                return fail("42703", "column \"" + name + "\" named in partition key does not exist", s.partition_loc);
            if (c->generated_sql)
                return fail("42P16", "cannot use generated column in partition key", s.partition_loc);
            type = c->type;
        }
        if (!e.opclass.parts.empty())
            return fail("0A000", "operator classes in a partition key are not supported", s.partition_loc);
        // The part compares in its COLLATE's collation, else in its column's or expression's.
        uint32_t coll = collatable(type.oid) ? type.coll : 0;
        if (!e.collation.parts.empty())
        {
            oid named = 0;
            if (!column_collation(e.collation, type, named))
                return false;
            coll = named;
        }
        if (coll == collations::conflict)
            return fail("42P22", "could not determine which collation to use for partition expression",
                        s.partition_loc);
        if (k.strategy == 'h' && !hashable_for_partitions(type))
            return fail("42704", "data type " + format_type(type.oid, type.typmod) +
                                     " has no default operator class for access method \"hash\"" +
                                     "\nHINT:  You must specify a hash operator class or define a default hash "
                                     "operator class for the data type.",
                        s.partition_loc);
        if (k.strategy != 'h' && (!btree_family(type.oid) || type.oid == types::json))
            return fail("42704", "data type " + format_type(type.oid, type.typmod) +
                                     " has no default operator class for access method \"btree\"" +
                                     "\nHINT:  You must specify a btree operator class or define a default btree "
                                     "operator class for the data type.",
                        s.partition_loc);
        // Postgres takes a column twice in a key (RANGE (a, a)), as a key of two parts.
        k.columns.push_back(c ? c->attnum : int16_t{0});
        k.collations.push_back(coll);
    }
    r.partitioning = std::move(k);
    return true;
}

void ddl::rename_in_partition_key(relation_desc& r, int16_t attnum, const std::string& to)
{
    if (!r.partitioning ||
        std::find(r.partitioning->expr_columns.begin(), r.partitioning->expr_columns.end(), attnum) ==
            r.partitioning->expr_columns.end())
        return;
    for (std::string& x : r.partitioning->exprs)
    {
        std::vector<ast::statement_ptr> stmts;
        ast::parse_error pe;
        if (!ast::parse("SELECT " + x + " FROM " + quote_identifier(schema_of(r.schema)) + "." + quote_identifier(r.name),
                        stmts, pe) ||
            stmts.size() != 1)
            continue;
        bind_context cx = m_cx;
        cx.catalog = m_cur.get();
        cx.superuser = true;
        cx.who = {};
        std::vector<ast::column_ref*> refs;
        cx.on_column = [&](const ast::column_ref& c, const relation_desc& t, int16_t a) {
            if (t.id == r.id && a == attnum && !c.fields.empty())
                refs.push_back(const_cast<ast::column_ref*>(&c));
        };
        std::unique_ptr<query> q;
        bind_error be;
        if (!db::bind(*stmts[0], cx, q, be) || refs.empty())
            continue;
        for (ast::column_ref* c : refs)
            c->fields.back() = to;
        const auto& sel = static_cast<const ast::select_statement&>(*stmts[0]).select;
        if (sel && !sel->targets.empty() && sel->targets[0].value)
            x = ast::to_sql(*sel->targets[0].value);
    }
}

bool ddl::unique_covers_key(const relation_desc& r)
{
    for (const index_desc& x : r.indexes)
    {
        if (!x.unique)
            continue;
        if (!r.partitioning->exprs.empty())
        {
            const char* what = x.primary ? "PRIMARY KEY" : "UNIQUE";
            fail("0A000", std::string("unsupported ") + what + " constraint with partition key definition");
            m_err.detail = std::string(what) + " constraints cannot be used when partition keys include expressions.";
            return false;
        }
        // A key part is covered by an index part on its column in its collation.
        const auto part_collation = [&](size_t j) -> uint32_t {
            const std::string name = j < x.collation.size() ? x.collation[j] : std::string();
            if (name.empty())
            {
                for (const column_desc& c : r.columns)
                    if (c.attnum == x.columns[j])
                        return c.collation;
                return 0;
            }
            if (name == "default")
                return 0;
            if (const predefined_collation* p = predefined_collation_named(name))
                return p->id;
            for (const collation_desc& d : m_cur->collations())
                if (d.name == name)
                    return d.id;
            return collations::conflict;
        };
        const auto same = [](uint32_t a, uint32_t b) {
            return (a == collations::default_ ? 0u : a) == (b == collations::default_ ? 0u : b);
        };
        for (size_t i = 0; i < r.partitioning->columns.size(); ++i)
        {
            const int16_t a = r.partitioning->columns[i];
            const uint32_t want = i < r.partitioning->collations.size() ? r.partitioning->collations[i] : 0;
            bool covered = false;
            for (size_t j = 0; j < x.columns.size() && !covered; ++j)
                covered = x.columns[j] == a && same(part_collation(j), want);
            if (!covered)
            {
                const column_desc* c = nullptr;
                for (const column_desc& y : r.columns)
                    if (y.attnum == a)
                        c = &y;
                // Postgres 19 names the constraint's kind in the message as in its detail.
                const std::string kind = x.primary ? "PRIMARY KEY" : "UNIQUE";
                fail("0A000", kind + " constraint on partitioned table must include all partitioning columns");
                m_err.detail = kind + " constraint on table \"" + r.name +
                               "\" lacks column \"" + (c ? c->name : std::string()) +
                               "\" which is part of the partition key.";
                return false;
            }
        }
    }
    return true;
}

// An hnsw index's WITH options (m 2 to 100, ef_construction 4 to 1000) or an ivfflat one's (lists 1 to 32768), as
// pgvector's reloptions take them.
bool ddl::vector_options(const std::string& method, const std::vector<ast::option>& with, std::vector<std::string>& out)
{
    struct bound
    {
        const char* name;
        int64_t lo, hi;
    };
    static constexpr bound hnsw[] = {{"m", 2, 100}, {"ef_construction", 4, 1000}};
    static constexpr bound ivfflat[] = {{"lists", 1, 32768}};
    const std::span<const bound> known = method == "hnsw" ? std::span<const bound>(hnsw) : std::span<const bound>(ivfflat);
    for (const ast::option& o : with)
    {
        const auto b = std::find_if(known.begin(), known.end(), [&](const bound& x) { return o.name == x.name; });
        if (b == known.end())
            return fail("22023", "unrecognized parameter \"" + o.name + "\"", o.loc);
        int64_t v = 0;
        const auto [p, ec] = std::from_chars(o.value.data(), o.value.data() + o.value.size(), v);
        if (o.k != ast::option::kind::number || ec != std::errc{} || p != o.value.data() + o.value.size())
            return fail("22023", "invalid value for integer option \"" + o.name + "\": " + o.value, o.loc);
        if (v < b->lo || v > b->hi)
            return fail("22023", "value " + o.value + " out of bounds for option \"" + o.name + "\"\nDETAIL:  Valid " +
                                     "values are between \"" + std::to_string(b->lo) + "\" and \"" +
                                     std::to_string(b->hi) + "\".",
                        o.loc);
        out.push_back(o.name + "=" + o.value);
    }
    return true;
}

// A partition's identity columns are its parent's (Postgres 17): the same kind, numbered from the parent's sequence.
static void inherit_identity(relation_desc& part, const relation_desc& parent)
{
    for (const column_desc& pc : parent.columns)
        if (!pc.dropped && pc.ident != column_desc::identity::none)
            for (column_desc& c : part.columns)
                if (!c.dropped && c.name == pc.name)
                {
                    c.ident = pc.ident;
                    c.default_sql = pc.default_sql;
                    c.not_null = true;
                }
}

// A detached partition's columns lose the identity they had of its parent, and keep their NOT NULL.
static void drop_inherited_identity(relation_desc& part, const relation_desc& parent)
{
    for (const column_desc& pc : parent.columns)
        if (!pc.dropped && pc.ident != column_desc::identity::none)
            for (column_desc& c : part.columns)
                if (!c.dropped && c.name == pc.name && c.default_sql == pc.default_sql)
                {
                    c.ident = column_desc::identity::none;
                    c.default_sql.reset();
                }
}

bool ddl::partition_column_options(relation_desc& r, const ast::create_table_statement& s,
                                   std::vector<ast::constraint>& table_constraints)
{
    for (const ast::column_def& cd : s.columns)
    {
        column_desc* c = nullptr;
        for (column_desc& y : r.columns)
            if (!y.dropped && y.name == cd.name)
                c = &y;
        if (!c)
            return fail("42703", "column \"" + cd.name + "\" does not exist", cd.loc);
        for (const ast::constraint& k : cd.constraints)
            switch (k.t)
            {
            case ast::constraint::type::not_null: c->not_null = true; break;
            case ast::constraint::type::null: break;
            case ast::constraint::type::default_: c->default_sql = default_text(*k.e, c->type, *m_cur); break;
            case ast::constraint::type::check:
            case ast::constraint::type::primary_key:
            case ast::constraint::type::unique:
            {
                ast::constraint t;
                t.t = k.t;
                t.name = k.name;
                t.loc = k.loc;
                if (k.e)
                    t.e = ast::expr_ptr(k.e.get());
                t.columns = {c->name};
                t.include = k.include;
                t.nulls_not_distinct = k.nulls_not_distinct;
                t.deferrable = k.deferrable;
                t.initially_deferred = k.initially_deferred;
                t.not_valid = k.not_valid;
                table_constraints.push_back(std::move(t));
                break;
            }
            default: return fail("0A000", "this column option of a partition is not supported", k.loc);
            }
    }
    return true;
}

bool ddl::partition_bound_of(const relation_desc& parent, const ast::partition_bound_spec& b, partition_bound& out)
{
    using K = ast::partition_bound_spec::kind;
    const partition_key& key = *parent.partitioning;
    const char st = key.strategy;
    if (b.k == K::default_)
    {
        if (st == 'h')
            return fail("42P16", "a hash-partitioned table may not have a default partition", b.loc);
        out.k = partition_bound::kind::default_;
        return true;
    }
    if ((st == 'r' && b.k != K::range) || (st == 'l' && b.k != K::list) || (st == 'h' && b.k != K::hash))
        return fail("42P16", std::string("invalid bound specification for a ") +
                                 (st == 'r' ? "range" : st == 'l' ? "list" : "hash") + " partition", b.loc);
    std::vector<type_ref> types;
    size_t ex = 0;
    for (const int16_t a : key.columns)
    {
        if (!a && ex < key.expr_types.size())
            types.push_back(key.expr_types[ex++]);
        for (const column_desc& c : parent.columns)
            if (a && c.attnum == a)
                types.push_back(c.type);
    }
    auto none = std::make_shared<relation_desc>();
    // One value made the key column's type, in its text form; MINVALUE and MAXVALUE in a range only.
    const auto value = [&](const ast::expr& e, type_ref t, bool range, partition_bound::value& v) {
        if (e.kind == ast::expr_kind::column)
        {
            const auto& c = static_cast<const ast::column_ref&>(e);
            if (range && c.fields.size() == 1 && (c.fields[0] == "minvalue" || c.fields[0] == "maxvalue"))
            {
                v.inf = c.fields[0] == "minvalue" ? -1 : 1;
                return true;
            }
            return fail("42P17", "cannot use column reference in partition bound expression", e.loc);
        }
        bound::expr_ptr x;
        bind_error be;
        if (!bind_expression(e, none, m_cx, t, x, be, expression_kind::column_default))
        {
            m_err = be;
            return false;
        }
        if (x->k != bound::kind::constant)
            return fail("42P17", "partition bound expression must be a constant", e.loc);
        const auto& k = static_cast<const bound::constant&>(*x);
        if (k.null)
        {
            if (range)
                return fail("22004", "cannot specify NULL in range bound", e.loc);
            return true;
        }
        arena a;
        datum d{};
        db_error de;
        if (!from_text(t, k.text, a, d, de, m_cx.time_zone))
            return fail(de.sqlstate.empty() ? "22P02" : de.sqlstate, de.message, e.loc);
        std::string text;
        to_text(t, d, text, m_cx.time_zone);
        v.text = std::move(text);
        return true;
    };
    if (b.k == K::list)
    {
        out.k = partition_bound::kind::list;
        for (const auto& e : b.in)
        {
            partition_bound::value v;
            if (!value(*e, types[0], false, v))
                return false;
            // A value listed twice is one value.
            if (std::find(out.in.begin(), out.in.end(), v) == out.in.end())
                out.in.push_back(std::move(v));
        }
        return true;
    }
    if (b.k == K::range)
    {
        out.k = partition_bound::kind::range;
        if (b.from.size() != types.size())
            return fail("42P16", "FROM must specify exactly one value per partitioning column", b.loc);
        if (b.to.size() != types.size())
            return fail("42P16", "TO must specify exactly one value per partitioning column", b.loc);
        for (int side = 0; side < 2; ++side)
        {
            const auto& in = side ? b.to : b.from;
            auto& vs = side ? out.to : out.from;
            for (size_t i = 0; i < in.size(); ++i)
            {
                partition_bound::value v;
                if (!value(*in[i], types[i], true, v))
                    return false;
                // After MINVALUE or MAXVALUE every later column takes it too, as Postgres requires it written.
                if (i && vs.back().inf && v.inf != vs.back().inf)
                    return fail("42P16", std::string("every bound following ") +
                                             (vs.back().inf < 0 ? "MINVALUE" : "MAXVALUE") + " must also be " +
                                             (vs.back().inf < 0 ? "MINVALUE" : "MAXVALUE"),
                                b.loc);
                vs.push_back(std::move(v));
            }
        }
        return true;
    }
    out.k = partition_bound::kind::hash;
    const auto number = [&](const std::string& t, uint32_t& n, const char* what) {
        int64_t v = 0;
        const auto [p, ec] = std::from_chars(t.data(), t.data() + t.size(), v);
        if (t.empty() || t[0] == '?' || ec != std::errc() || p != t.data() + t.size() || v < 0 || v > INT32_MAX)
            return fail("42P16", std::string(what), b.loc);
        n = static_cast<uint32_t>(v);
        return true;
    };
    if (!b.modulus.empty() && b.modulus[0] == '?')
        return fail("42P16", "unrecognized hash partition bound specification \"" + b.modulus.substr(1) + "\"", b.loc);
    if (b.modulus.empty())
        return fail("42P16", "modulus for hash partition must be specified", b.loc);
    if (b.remainder.empty())
        return fail("42P16", "remainder for hash partition must be specified", b.loc);
    if (!number(b.modulus, out.modulus, "modulus for hash partition must be an integer value greater than zero") ||
        out.modulus == 0)
        return fail("42P16", "modulus for hash partition must be an integer value greater than zero", b.loc);
    if (!number(b.remainder, out.remainder,
                "remainder for hash partition must be an integer value greater than or equal to zero"))
        return false;
    if (out.remainder >= out.modulus)
        return fail("42P16", "remainder for hash partition must be less than modulus", b.loc);
    return true;
}

// A btree's WITH options, as reloptions keeps them: fillfactor (10 to 100) and deduplicate_items.
bool ddl::index_options(const std::vector<ast::option>& with, std::vector<std::string>& out)
{
    for (const ast::option& o : with)
    {
        if (o.name == "fillfactor")
        {
            int64_t v = 0;
            const auto [p, ec] = std::from_chars(o.value.data(), o.value.data() + o.value.size(), v);
            if (o.k != ast::option::kind::number || ec != std::errc{} || p != o.value.data() + o.value.size())
                return fail("22023", "invalid value for integer option \"fillfactor\": " + o.value, o.loc);
            if (v < 10 || v > 100)
                return fail("22023", "value " + o.value + " out of bounds for option \"fillfactor\"\nDETAIL:  Valid "
                                     "values are between \"10\" and \"100\".", o.loc);
        }
        else if (o.name == "deduplicate_items")
        {
            static constexpr std::string_view words[] = {"on", "off", "true", "false", "yes", "no", "1", "0", "t", "f"};
            if (o.k != ast::option::kind::none &&
                std::find(std::begin(words), std::end(words), o.value) == std::end(words))
                return fail("22023", "invalid value for boolean option \"deduplicate_items\": " + o.value, o.loc);
        }
        else
            return fail("22023", "unrecognized parameter \"" + o.name + "\"", o.loc);
        out.push_back(o.name + "=" + (o.k == ast::option::kind::none ? std::string("true") : o.value));
    }
    return true;
}

bool ddl::create_index(const ast::create_index_statement& s)
{
    m_out.tag = "CREATE INDEX";
    const relation_desc* t = lookup(s.table, false, "relation");
    if (!t)
        return false;
    if (t->k != relation_desc::kind::table && t->k != relation_desc::kind::materialized_view &&
        t->k != relation_desc::kind::partitioned)
        return fail("42809", "cannot create index on relation \"" + t->name + "\"", s.table.loc);
    if (!owner(*t))
        return false;
    // gin: an index of items, GIN's or GiST's (db_gist.h).
    const bool hash = s.method == "hash", gin = gist::keyed_items(s.method), gist_ix = s.method == "gist";
    const bool vector = (s.method == "hnsw" || s.method == "ivfflat") && m_cx.catalog->extension("vector");
    if (!s.method.empty() && s.method != "btree" && !hash && !gin && !vector)
    {
        if (s.method == "hnsw" || s.method == "ivfflat")
            return fail("42704", "access method \"" + s.method + "\" does not exist", s.loc);
        return fail("0A000", "access method \"" + s.method + "\" is not supported yet", s.loc);
    }
    // pgvector's: one part, no UNIQUE, no INCLUDE, no order; a class always named for hnsw, which has no default.
    if (vector)
    {
        const auto refuse = [&](const char* what) {
            return fail("0A000", "access method \"" + s.method + "\" does not support " + what, s.loc);
        };
        if (s.unique)
            return refuse("unique indexes");
        if (s.elems.size() > 1)
            return refuse("multicolumn indexes");
        if (!s.include.empty())
            return refuse("included columns");
        std::vector<std::string> given;
        if (!vector_options(s.method, s.with, given))
            return false;
    }
    if (gin)
    {
        if (s.unique)
            return fail("0A000", "access method \"" + s.method + "\" does not support unique indexes", s.loc);
        if (!s.include.empty())
            return fail("0A000", "access method \"" + s.method + "\" does not support included columns", s.loc);
        std::vector<std::string> given;
        if (!gin_options(s.with, given, gist_ix))
            return false;
    }
    // A hash index is a B+-tree here, held to what Postgres' hash access method takes: one key, equality alone.
    if (hash)
    {
        const auto refuse = [&](const char* what) {
            return fail("0A000", std::string("access method \"hash\" does not support ") + what, s.loc);
        };
        if (s.unique)
            return refuse("unique indexes");
        if (s.elems.size() > 1)
            return refuse("multicolumn indexes");
        if (!s.include.empty())
            return refuse("included columns");
        for (const ast::index_elem& e : s.elems)
        {
            if (e.d != ast::sort_by::dir::none)
                return refuse("ASC/DESC options");
            if (e.n != ast::sort_by::nulls::none)
                return refuse("NULLS FIRST/LAST options");
        }
        for (const ast::option& o : s.with)
            if (o.name != "fillfactor")
                return fail("22023", "unrecognized parameter \"" + o.name + "\"", o.loc);
    }
    relation_desc r = *t;
    index_desc x;
    if (hash || gin || vector)
        x.method = s.method;
    int32_t part_typmod = -1;
    bool ok = true;
    std::string cols;
    for (const ast::index_elem& e : s.elems)
    {
        type_oid part_type = 0;
        if (!e.column.empty())
        {
            const column_desc* c = r.column(e.column, m_cx.mysql);
            if (!c)
                return fail("42703", "column \"" + e.column + "\" does not exist", s.loc);
            x.columns.push_back(c->attnum);
            x.exprs.emplace_back();
            cols += (cols.empty() ? "" : "_") + e.column;
            part_type = c->type.oid;
            part_typmod = c->type.typmod;
        }
        else
        {
            x.columns.push_back(0);
            x.exprs.push_back(ast::to_sql(*e.e));
            auto rel = std::make_shared<relation_desc>(r);
            bound::expr_ptr b;
            bind_error be;
            if (!bind_expression(*e.e, rel, m_cx, std::nullopt, b, be, expression_kind::index_expression))
            {
                m_err = be;
                return false;
            }
            cols += (cols.empty() ? "" : "_") + index_column_name(x.exprs.back());
            part_type = b->type.oid;
            part_typmod = b->type.typmod;
        }
        if (!gin && !vector && !keyable(part_type, e.opclass.parts.empty() ? std::string() : e.opclass.last(), s.loc))
            return false;
        if (gin)
        {
            // The part's class, then its order options, as ComputeIndexAttrs takes them.
            gin::opclass c{};
            std::string state, msg;
            if (!gist::index_class(s.method, e.opclass.parts.empty() ? std::string() : e.opclass.last(), part_type,
                                   format_type(part_type, -1), m_cx.catalog->extension("btree_gist") != nullptr, c,
                                   state, msg))
                return fail(state, msg + (state == "42704" && e.opclass.parts.empty()
                                              ? "\nHINT:  You must specify an operator class for the index or define a "
                                                "default operator class for the data type."
                                              : ""),
                            s.loc);
            // A class in Lua keeps a tree of its own (db_gist_tree.h): over one part, a column or an expression.
            if (c == gin::opclass::lua_ops && s.elems.size() != 1)
                return fail("0A000", "an index of operator class \"" + gist::class_name(c, part_type) +
                                         "\" in Lua is over one column or expression", e.loc ? e.loc : s.loc);
            if (e.d != ast::sort_by::dir::none)
                return fail("0A000", "access method \"" + s.method + "\" does not support ASC/DESC options", e.loc ? e.loc : s.loc);
            if (e.n != ast::sort_by::nulls::none)
                return fail("0A000", "access method \"" + s.method + "\" does not support NULLS FIRST/LAST options",
                            e.loc ? e.loc : s.loc);
        }
        if (vector)
        {
            vec::opclass c{};
            db_error err;
            const std::string named = e.opclass.parts.empty() ? std::string() : e.opclass.last();
            if (!vec::opclass_for(s.method, named, part_type, format_type(part_type, -1), c, err))
            {
                return fail(err.sqlstate, err.message + (err.hint.empty() ? "" : "\nHINT:  " + err.hint), s.loc);
            }
            if (e.d != ast::sort_by::dir::none)
                return fail("0A000", "access method \"" + s.method + "\" does not support ASC/DESC options", s.loc);
            if (e.n != ast::sort_by::nulls::none)
                return fail("0A000", "access method \"" + s.method + "\" does not support NULLS FIRST/LAST options", s.loc);
            if (db_error de; !vec::index_dims_ok(s.method, part_type, part_typmod, de))
                return fail(de.sqlstate, de.message, s.loc);
        }
        x.desc.push_back(e.d == ast::sort_by::dir::desc);
        x.nulls_first.push_back(e.n == ast::sort_by::nulls::none ? x.desc.back() : e.n == ast::sort_by::nulls::first);
        x.opclass.push_back(e.opclass.parts.empty() ? std::string() : e.opclass.last());
        // A GIN part's default class is not named, as pg_get_indexdef leaves it out.
        if (gin && !x.opclass.back().empty() && x.opclass.back() != "jsonb_path_ops")
            x.opclass.back().clear();
        if (oid known = 0; !e.collation.parts.empty() && !column_collation(e.collation, type_ref{part_type, -1}, known))
            return false;
        x.collation.push_back(e.collation.parts.empty() ? std::string() : e.collation.last());
    }
    x.include = attnums(r, s.include, s.loc, ok);
    if (!ok)
        return false;
    for (const std::string& n : s.include)
        cols += (cols.empty() ? "" : "_") + n;
    if (vector ? !vector_options(s.method, s.with, x.options)
               : gin ? !gin_options(s.with, x.options, gist_ix) : !index_options(s.with, x.options))
        return false;
    if (vector && s.method == "hnsw")
    {
        // Checked as the build starts in pgvector, after the options and the class.
        int64_t m = 16, efc = 64;
        for (const std::string& o : x.options)
            (o.rfind("m=", 0) == 0 ? m : efc) = std::stoll(o.substr(o.find('=') + 1));
        if (efc < 2 * m)
            return fail("22023", "ef_construction must be greater than or equal to 2 * m", s.loc);
    }
    x.unique = s.unique;
    x.nulls_not_distinct = s.nulls_not_distinct;
    if (s.where)
    {
        x.where_sql = ast::to_sql(*s.where);
        auto rel = std::make_shared<relation_desc>(r);
        bound::expr_ptr b;
        bind_error be;
        if (!bind_expression(*s.where, rel, m_cx, type_ref{types::bool_, -1}, b, be, expression_kind::index_predicate))
        {
            m_err = be;
            return false;
        }
    }
    x.name = s.name.empty() ? choose(r.schema, r.name, cols, "idx") : s.name;
    if (name_taken(r.schema, x.name))
    {
        if (s.if_not_exists)
        {
            notice("relation \"" + x.name + "\" already exists, skipping");
            m_out.view = m_cur;
            return true;
        }
        return fail("42P07", "relation \"" + x.name + "\" already exists", s.loc);
    }
    x.tree = m_env.create_tree();
    x.id = first_user_oid + x.tree;
    // ON ONLY: invalid until each partition's index is attached to it, as Postgres marks it.
    if (r.k == relation_desc::kind::partitioned && s.only && !m_cur->partitions(r.id).empty())
        x.valid = false;
    r.indexes.push_back(x);
    if (r.k == relation_desc::kind::partitioned)
    {
        // A partitioned table's index is its partitions' (Postgres' partitioned index), each made on them.
        if (!unique_covers_key(r))
            return false;
        put(r);
        if (s.only)
        {
            m_out.view = m_cur;
            return true;
        }
        const oid parent_id = r.id;
        for (const relation_desc* p : m_cur->partitions(parent_id))
        {
            ast::create_index_statement c;
            c.loc = s.loc;
            c.unique = s.unique;
            c.table.parts = {schema_of(p->schema), p->name};
            c.method = s.method;
            c.include = s.include;
            c.nulls_not_distinct = s.nulls_not_distinct;
            c.with = s.with;
            // The expressions are borrowed from the statement and given back below.
            for (const ast::index_elem& e : s.elems)
            {
                ast::index_elem y;
                y.column = e.column;
                y.e = ast::expr_ptr(e.e.get());
                y.collation = e.collation;
                y.opclass = e.opclass;
                y.d = e.d;
                y.n = e.n;
                c.elems.push_back(std::move(y));
            }
            c.where = ast::expr_ptr(s.where.get());
            const bool ok = create_index(c);
            for (ast::index_elem& y : c.elems)
            {
                ast::expr* given_back = y.e.release();
                (void)given_back;
            }
            ast::expr* given_back = c.where.release();
            (void)given_back;
            if (!ok)
                return false;
            // The partition's new index is the last it holds: it is part of this one (pg_inherits, ATTACH PARTITION).
            relation_desc pr = *m_cur->relation(p->id);
            pr.indexes.back().parent = x.id;
            put(pr);
        }
        m_out.tag = "CREATE INDEX";
        m_out.view = m_cur;
        return true;
    }
    put(r);
    m_out.fills.push_back({shared(r), x.id});
    m_out.view = m_cur;
    return true;
}

bool ddl::create_sequence(const ast::create_sequence_statement& s)
{
    m_out.tag = "CREATE SEQUENCE";
    relation_desc r;
    bool temp = s.temp;
    if (!creation_schema(s.name, r.schema, r.name, temp))
        return false;
    if (name_taken(r.schema, r.name))
    {
        if (s.if_not_exists)
        {
            notice("relation \"" + r.name + "\" already exists, skipping");
            m_out.view = m_cur;
            return true;
        }
        return fail("42P07", "relation \"" + r.name + "\" already exists", s.name.loc);
    }
    r.k = relation_desc::kind::sequence;
    r.owner = m_cx.user;
    r.temporary = temp;
    r.tree = m_env.create_tree();
    r.id = first_user_oid + r.tree;
    sequence_desc d;
    d.type = {types::int8, -1};
    if (!sequence_from(s.options, d, false, nullptr))
        return false;
    // process_owned_by: NONE, or table.column of a table in the sequence's schema.
    for (const ast::option& x : s.options.items)
        if (x.name == "owned by" && x.k == ast::option::kind::list)
        {
            if (x.list.size() == 1)
            {
                if (x.list[0] != "none")
                {
                    fail("42601", "invalid OWNED BY option");
                    m_err.hint = "Specify OWNED BY table.column or OWNED BY NONE.";
                    return false;
                }
                continue;
            }
            ast::qname tn;
            tn.parts.assign(x.list.begin(), x.list.end() - 1);
            const relation_desc* t = lookup(tn, false, "relation");
            if (!t)
                return false;
            if (t->schema != r.schema)
                return fail("55000", "sequence must be in same schema as table it is linked to");
            const column_desc* c = t->column(x.list.back());
            if (!c)
                return fail("42703", "column \"" + x.list.back() + "\" of relation \"" + t->name + "\" does not exist");
            d.owned_by_relation = t->id;
            d.owned_by_column = c->attnum;
        }
    d.state = r.tree;
    r.sequence = d;
    put(r);
    m_out.view = m_cur;
    return true;
}

bool ddl::create_view(const ast::create_view_statement& s)
{
    m_out.tag = s.materialized ? "CREATE MATERIALIZED VIEW" : "CREATE VIEW";
    if (s.materialized)
        return create_matview(s);
    if (s.recursive)
        return fail("0A000", "CREATE RECURSIVE VIEW is not supported yet", s.loc);
    // The query bound first: a view over a temporary relation is temporary itself, as Postgres makes it.
    std::unique_ptr<query> q;
    // A view's query is kept: a regrole or regdatabase constant in it is refused.
    m_binder.stored = true;
    const bool bound_ok = m_binder.select(*s.query, nullptr, q);
    m_binder.stored = false;
    if (!bound_ok)
        return false;
    relation_desc r;
    bool temp = s.temp;
    if (!temp && reads_temporary(*q))
    {
        temp = true;
        notice("view \"" + s.name.last() + "\" will be a temporary view");
    }
    if (!creation_schema(s.name, r.schema, r.name, temp))
        return false;
    const relation_desc* old = m_cur->relation(r.schema, r.name);
    if (old && !(s.or_replace && old->k == relation_desc::kind::view))
        return fail(old->k == relation_desc::kind::view ? "42P07" : "42809",
                    old->k == relation_desc::kind::view ? "relation \"" + r.name + "\" already exists"
                                                        : "\"" + r.name + "\" is not a view",
                    s.name.loc);
    if (!old && name_taken(r.schema, r.name))
        return fail("42P07", "relation \"" + r.name + "\" already exists", s.name.loc);
    r.k = relation_desc::kind::view;
    r.owner = old ? old->owner : m_cx.user;
    r.id = old ? old->id : m_env.new_oid();
    r.temporary = temp;
    r.view_sql = ast::to_sql(*s.query);
    r.check_option = s.check_option == ast::create_view_statement::check::local      ? relation_desc::check::local
                     : s.check_option == ast::create_view_statement::check::cascaded ? relation_desc::check::cascaded
                                                                                     : relation_desc::check::none;
    for (const ast::option& o : s.with)
        if (o.name == "check_option")
        {
            if (o.value != "local" && o.value != "cascaded")
                return fail("22023", "invalid value for enum option \"check_option\": " + o.value, s.loc);
            r.check_option = o.value == "local" ? relation_desc::check::local : relation_desc::check::cascaded;
        }
    size_t i = 0;
    for (const target_entry& t : q->targets)
    {
        if (t.junk)
            continue;
        column_desc c;
        c.name = i < s.columns.size() ? s.columns[i] : t.name;
        c.attnum = static_cast<int16_t>(r.columns.size() + 1);
        c.type = t.e->type.oid == types::unknown ? type_ref{types::text, -1} : t.e->type;
        if (r.column(c.name, m_cx.mysql))
            return fail("42701", "column \"" + c.name + "\" specified more than once", s.loc);
        r.columns.push_back(std::move(c));
        ++i;
    }
    if (s.columns.size() > r.columns.size())
        return fail("42601", "CREATE VIEW specifies more column names than columns", s.loc);
    if (old)
    {
        // OR REPLACE keeps the old columns: same names and types first, new ones only after them (Postgres' rule).
        for (size_t k = 0; k < old->columns.size(); ++k)
        {
            if (k >= r.columns.size())
                return fail("42P16", "cannot drop columns from view", s.loc);
            if (old->columns[k].name != r.columns[k].name)
                return fail("42P16", "cannot change name of view column \"" + old->columns[k].name + "\" to \"" +
                                         r.columns[k].name + "\"", s.loc);
            if (old->columns[k].type.oid != r.columns[k].type.oid)
                return fail("42P16", "cannot change data type of view column \"" + old->columns[k].name + "\"", s.loc);
        }
    }
    // A check option needs a view that INSERT and UPDATE reach the table through.
    if (r.check_option != relation_desc::check::none)
    {
        std::vector<bool> cols;
        std::string why;
        if (!view_updatability(std::make_shared<const relation_desc>(r), m_cx, cols, &why))
            return fail("0A000", "WITH CHECK OPTION is supported only on automatically updatable views\nHINT:  " + why,
                        s.loc);
    }
    put(r);
    m_out.view = m_cur;
    return true;
}

bool ddl::create_matview(const ast::create_view_statement& s)
{
    relation_desc r;
    bool temp = false;
    if (!creation_schema(s.name, r.schema, r.name, temp))
        return false;
    // IF NOT EXISTS answers before the query is looked at, as CreateTableAsRelExists does.
    if (s.if_not_exists && name_taken(r.schema, r.name))
    {
        notice("relation \"" + r.name + "\" already exists, skipping");
        m_out.view = m_cur;
        return true;
    }
    std::unique_ptr<query> q;
    // A view's query is kept: a regrole or regdatabase constant in it is refused.
    m_binder.stored = true;
    const bool bound_ok = m_binder.select(*s.query, nullptr, q);
    m_binder.stored = false;
    if (!bound_ok)
        return false;
    if (reads_temporary(*q))
        return fail("0A000", "materialized views must not use temporary tables or views", s.loc);
    if (name_taken(r.schema, r.name))
        return fail("42P07", "relation \"" + r.name + "\" already exists");
    size_t i = 0;
    for (const target_entry& t : q->targets)
    {
        if (t.junk)
            continue;
        column_desc c;
        c.name = i < s.columns.size() ? s.columns[i] : t.name;
        c.attnum = static_cast<int16_t>(r.columns.size() + 1);
        c.type = t.e->type.oid == types::unknown ? type_ref{types::text, -1} : t.e->type;
        if (r.column(c.name, m_cx.mysql))
            return fail("42701", "column \"" + c.name + "\" specified more than once", s.loc);
        r.columns.push_back(std::move(c));
        ++i;
    }
    if (s.columns.size() > r.columns.size())
        return fail("42601", "too many column names were specified", s.loc);
    // Stored as a table without a primary key is, its rows put in by the INSERT the session runs after.
    r.k = relation_desc::kind::materialized_view;
    r.owner = m_cx.user;
    r.tree = m_env.create_tree();
    r.id = first_user_oid + r.tree;
    r.rows = -1;
    r.hidden_key = true;
    r.rowid_state = m_env.create_tree();
    r.view_sql = ast::to_sql(*s.query);
    r.populated = !s.with_no_data;
    put(r);
    if (r.populated)
        m_out.view_rows = ddl_effect::view_fill{r.id, false};
    m_out.view = m_cur;
    return true;
}

bool ddl::refresh(const ast::refresh_statement& s)
{
    m_out.tag = "REFRESH MATERIALIZED VIEW";
    const relation_desc* r = lookup(s.name, false, "relation");
    if (!r)
        return false;
    if (r->k != relation_desc::kind::materialized_view)
        return fail("42809", "\"" + r->name + "\" is not a materialized view", s.name.loc);
    // REFRESH is MAINTAIN's, as in Postgres 17 on, which the owner holds.
    bind_error re;
    if (!check_relation_rights(m_cx, *r, acl::maintain, re))
        return fail(re.sqlstate, re.message);
    if (s.concurrently && s.no_data)
        return fail("42601", "CONCURRENTLY and WITH NO DATA options cannot be used together");
    if (s.concurrently && !r->populated)
        return fail("0A000", "CONCURRENTLY cannot be used when the materialized view is not populated");
    if (s.concurrently && std::none_of(r->indexes.begin(), r->indexes.end(), [](const index_desc& x) {
            return x.unique && !x.where_sql && x.valid &&
                   std::none_of(x.columns.begin(), x.columns.end(), [](int16_t a) { return a == 0; });
        }))
    {
        fail("55000", "cannot refresh materialized view \"" + schema_of(r->schema) + "." + r->name + "\" concurrently");
        m_err.hint = "Create a unique index with no WHERE clause on one or more columns of the materialized view.";
        return false;
    }
    if (!not_in_use(*r, "REFRESH MATERIALIZED VIEW"))
        return false;
    // CONCURRENTLY merges the new rows into the same trees (refresh_by_match_merge): readers go on reading them.
    if (s.concurrently)
    {
        m_out.view_rows = ddl_effect::view_fill{r->id, true};
        m_out.view = m_cur;
        return true;
    }
    // New, empty trees as TRUNCATE makes them; the old ones go with the commit.
    relation_desc n = *r;
    m_out.dropped.push_back(n.tree);
    n.tree = m_env.create_tree();
    for (index_desc& x : n.indexes)
    {
        m_out.dropped.push_back(x.tree);
        x.tree = m_env.create_tree();
    }
    n.rows = -1;
    n.populated = !s.no_data;
    put(n);
    if (n.populated)
        m_out.view_rows = ddl_effect::view_fill{n.id, s.concurrently};
    m_out.view = m_cur;
    return true;
}

bool ddl::create_schema(const ast::create_schema_statement& s)
{
    m_out.tag = "CREATE SCHEMA";
    const std::string name = s.name.empty() ? s.authorization : s.name;
    if (name.empty())
        return fail("42601", "CREATE SCHEMA needs a name", s.loc);
    if (name.rfind("pg_", 0) == 0)
        return fail("42939", "unacceptable schema name \"" + name + "\"", s.loc);
    if (m_cur->schema(name))
    {
        if (s.if_not_exists)
        {
            notice("schema \"" + name + "\" already exists, skipping");
            m_out.view = m_cur;
            return true;
        }
        return fail("42P06", "schema \"" + name + "\" already exists", s.loc);
    }
    schema_desc d;
    d.id = m_env.new_oid();
    d.name = name;
    d.owner = s.authorization.empty() ? m_cx.user : s.authorization;
    std::vector<catalog_change> ch;
    catalog::put_schema(d, ch);
    apply(std::move(ch));
    // Its elements are created in it, their foreign keys after them all, so one may name a table made later.
    m_schema_override = d.id;
    std::vector<deferred_fk> fks;
    m_deferred_fks = &fks;
    for (const auto& e : s.elements)
    {
        const std::string tag = m_out.tag;
        if (!run(*e))
            return m_deferred_fks = nullptr, false;
        m_out.tag = tag;
    }
    m_deferred_fks = nullptr;
    for (const deferred_fk& f : fks)
    {
        const relation_desc* t = m_cur->relation(f.table);
        if (!t)
            continue;
        relation_desc r = *t;
        if (!add_constraint(r, f.owned ? *f.owned : *f.given, false))
            return false;
        put(r);
    }
    m_schema_override = 0;
    m_out.view = m_cur;
    return true;
}

bool ddl::create_extension(const ast::create_extension_statement& s)
{
    m_out.tag = "CREATE EXTENSION";
    if (s.name == "plpgsql" || m_cur->extension(s.name))
    {
        if (s.if_not_exists)
        {
            notice("extension \"" + s.name + "\" already exists, skipping");
            m_out.view = m_cur;
            return true;
        }
        return fail("42710", "extension \"" + s.name + "\" already exists", s.loc);
    }
    const builtin_extension* b = nullptr;
    for (const builtin_extension& x : builtin_extensions)
        if (x.name == s.name)
            b = &x;
    if (!b)
        return fail("0A000", "extension \"" + s.name + "\" is not available\nHINT:  The sql runtime has pgcrypto "
                             "(gen_random_uuid), uuid-ossp, citext, vector (pgvector) and plpgsql built in and loads no other extension.", s.loc);
    if (!s.version.empty() && s.version != b->version)
        return fail("22023", "extension \"" + s.name + "\" has no installation script nor update path for version \"" +
                                 s.version + "\"", s.loc);
    ast::qname at;
    if (!s.schema.empty())
        at.parts.push_back(s.schema);
    at.parts.push_back(s.name);
    at.loc = s.loc;
    extension_desc d;
    std::string name;
    bool temp = false;
    if (!creation_schema(at, d.schema, name, temp))
        return false;
    d.id = m_env.new_oid();
    d.name = s.name;
    d.owner = m_cx.user;
    d.version = std::string(b->version);
    std::vector<catalog_change> ch;
    catalog::put_extension(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::publication_objects(const ast::publication_statement& s, publication_desc& d)
{
    using A = ast::publication_statement::act;
    for (const ast::publication_object& o : s.objects)
    {
        if (o.schema)
        {
            if (!who().superuser)
                return fail("42501", "must be superuser to add or set schemas");
            const std::string nm = o.name.parts.empty() ? (m_cx.search_path.empty() ? "" : m_cx.search_path.front())
                                                        : o.name.parts.back();
            const schema_desc* sc = find_schema(m_cx, nm);
            if (!sc)
                return fail("3F000", "schema \"" + nm + "\" does not exist");
            const auto has = std::ranges::find_if(d.schemas, [&](const auto& x) { return x.second == sc->id; });
            if (s.a == A::drop)
            {
                if (has == d.schemas.end())
                    return fail("42704", "tables from schema \"" + sc->name + "\" are not part of the publication");
                d.schemas.erase(has);
                continue;
            }
            if (has != d.schemas.end())
            {
                if (s.a == A::add)
                    return fail("42710", "schema \"" + sc->name + "\" is already member of publication \"" + d.name + "\"");
                continue;
            }
            d.schemas.emplace_back(m_env.new_oid(), sc->id);
            continue;
        }
        const relation_desc* r = lookup(o.name, false, "relation");
        if (!r)
            return false;
        const auto has = std::ranges::find_if(d.tables, [&](const auto& x) { return x.relation == r->id; });
        if (s.a == A::drop)
        {
            if (has == d.tables.end())
                return fail("42704", "relation \"" + r->name + "\" is not part of the publication");
            d.tables.erase(has);
            continue;
        }
        if (r->k != relation_desc::kind::table)
        {
            const char* what = r->k == relation_desc::kind::view               ? "views"
                               : r->k == relation_desc::kind::materialized_view ? "materialized views"
                               : r->k == relation_desc::kind::sequence          ? "sequences"
                                                                                : "this kind of relation";
            return fail("42809", "cannot add relation \"" + r->name + "\" to publication\nDETAIL:  This operation is not "
                                 "supported for " + what + ".");
        }
        if (r->temporary)
            return fail("42809", "cannot add relation \"" + r->name + "\" to publication\nDETAIL:  This operation is not "
                                 "supported for temporary tables.");
        if (!must_own(r->owner, "table", r->name))
            return false;
        publication_desc::table t;
        t.relation = r->id;
        for (const std::string& c : o.columns)
        {
            const column_desc* cd = r->column(c);
            if (!cd || cd->dropped)
                return fail("42703", "column \"" + c + "\" of relation \"" + r->name + "\" does not exist");
            if (std::ranges::find(t.columns, cd->attnum) != t.columns.end())
                return fail("42701", "duplicate column \"" + c + "\" in publication column list");
            t.columns.push_back(cd->attnum);
        }
        std::ranges::sort(t.columns);
        if (o.where)
        {
            // Bound over the table now, as Postgres checks it at CREATE: its columns, a boolean, no subquery.
            bound::expr_ptr b;
            bind_error be;
            if (!bind_expression(*o.where, shared(*r), m_cx, type_ref{types::bool_, -1}, b, be, expression_kind::check))
            {
                m_err = be;
                return false;
            }
            t.where = "(" + ast::to_sql(*o.where) + ")";
        }
        if (has != d.tables.end())
        {
            if (s.a != A::set)
                return fail("42710", "relation \"" + r->name + "\" is already member of publication \"" + d.name + "\"");
            t.id = has->id;
            *has = std::move(t);
            continue;
        }
        t.id = m_env.new_oid();
        d.tables.push_back(std::move(t));
    }
    return true;
}

bool ddl::publication(const ast::publication_statement& s)
{
    using A = ast::publication_statement::act;
    m_out.tag = s.a == A::create ? "CREATE PUBLICATION" : "ALTER PUBLICATION";
    publication_desc d;
    if (s.a == A::create)
    {
        if (m_cur->publication(s.name))
            return fail("42710", "publication \"" + s.name + "\" already exists");
        if ((s.all_tables || s.all_sequences) && !who().superuser)
            return fail("42501", "must be superuser to create a FOR ALL TABLES or ALL SEQUENCES publication");
        d.id = m_env.new_oid();
        d.name = s.name;
        d.owner = m_cx.user;
        d.all_tables = s.all_tables;
        d.all_sequences = s.all_sequences;
    }
    else
    {
        const publication_desc* x = m_cur->publication(s.name);
        if (!x)
            return fail("42704", "publication \"" + s.name + "\" does not exist");
        if (!must_own(x->owner, "publication", x->name))
            return false;
        d = *x;
    }
    if (s.a == A::rename)
    {
        if (m_cur->publication(s.new_name))
            return fail("42710", "publication \"" + s.new_name + "\" already exists");
        d.name = s.new_name;
    }
    else if (s.a == A::owner)
    {
        std::string to;
        if (!role_name(s.owner, to, false))
            return false;
        if (!who().superuser && !member_of(rcat(), who().user, to, false))
            return fail("42501", "must be able to SET ROLE \"" + to + "\"");
        d.owner = to;
    }
    else if ((s.a == A::add || s.a == A::set || s.a == A::drop) && (d.all_tables || d.all_sequences))
    {
        const std::string kind = d.all_tables && d.all_sequences ? "FOR ALL TABLES, ALL SEQUENCES"
                                 : d.all_tables                  ? "FOR ALL TABLES"
                                                                 : "FOR ALL SEQUENCES";
        // Postgres 19 names schemas where the first object is one, else tables or sequences.
        const bool schemas = !s.objects.empty() && s.objects.front().schema;
        return fail("55000", "publication \"" + d.name + "\" is defined as " + kind + "\nDETAIL:  " +
                                 (schemas ? "Schemas" : "Tables or sequences") + " cannot be added to or dropped from " +
                                 kind + " publications.");
    }
    if (s.a == A::set)
    {
        // SET replaces the publication's objects of each kind it names.
        const bool tables = std::ranges::any_of(s.objects, [](const auto& o) { return !o.schema; });
        const bool schemas = std::ranges::any_of(s.objects, [](const auto& o) { return o.schema; });
        auto before = d.tables;
        if (tables)
            d.tables.clear();
        if (schemas)
            d.schemas.clear();
        if (!publication_objects(s, d))
            return false;
        // A table set again keeps its row's OID.
        for (auto& t : d.tables)
            for (const auto& b : before)
                if (b.relation == t.relation)
                    t.id = b.id;
    }
    else if ((s.a == A::create || s.a == A::add || s.a == A::drop) && !publication_objects(s, d))
        return false;
    if (s.a == A::create || s.a == A::options)
    {
        bool publish_seen = false;
        for (const ast::option& o : s.options)
        {
            const auto truth = [&](bool& out) {
                const std::string& v = o.value;
                out = o.k == ast::option::kind::none || v == "true" || v == "on" || v == "1" || v == "yes";
                if (out || v == "false" || v == "off" || v == "0" || v == "no")
                    return true;
                return fail("22023", o.name + " requires a Boolean value");
            };
            if (o.name == "publish")
            {
                if (publish_seen)
                    return fail("42601", "conflicting or redundant options", o.loc);
                publish_seen = true;
                d.insert = d.update = d.remove = d.truncate = false;
                size_t at = 0;
                const std::string& v = o.value;
                while (at <= v.size())
                {
                    size_t end = v.find(',', at);
                    if (end == std::string::npos)
                        end = v.size();
                    std::string w = v.substr(at, end - at);
                    std::erase_if(w, [](char c) { return c == ' ' || c == '\t'; });
                    for (char& c : w)
                        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                    if (w == "insert")
                        d.insert = true;
                    else if (w == "update")
                        d.update = true;
                    else if (w == "delete")
                        d.remove = true;
                    else if (w == "truncate")
                        d.truncate = true;
                    else if (!w.empty() || v.empty())
                        return fail("22023", "unrecognized value for publication option \"publish\": \"" + w + "\"");
                    at = end + 1;
                }
            }
            else if (o.name == "publish_via_partition_root")
            {
                if (!truth(d.via_root))
                    return false;
            }
            else if (o.name == "publish_generated_columns")
            {
                if (o.value == "none")
                    d.generated = 'n';
                else if (o.value == "stored")
                    d.generated = 's';
                else
                    return fail("22023", "invalid value for publication parameter \"publish_generated_columns\": \"" +
                                             o.value + "\"\nDETAIL:  Valid values are \"none\" and \"stored\".");
            }
            else
                return fail("42601", "unrecognized publication parameter: \"" + o.name + "\"");
        }
        if (d.all_sequences && !s.options.empty())
            notice("publication parameters are not applicable to sequence synchronization and will be ignored for "
                   "sequences");
    }
    std::vector<catalog_change> ch;
    catalog::put_publication(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

void ddl::unpublish(oid id)
{
    for (const publication_desc& p : m_cur->publications())
        if (std::ranges::any_of(p.tables, [&](const auto& t) { return t.relation == id; }) ||
            std::ranges::any_of(p.schemas, [&](const auto& x) { return x.second == id; }))
        {
            publication_desc d = p;
            std::erase_if(d.tables, [&](const auto& t) { return t.relation == id; });
            std::erase_if(d.schemas, [&](const auto& x) { return x.second == id; });
            std::vector<catalog_change> ch;
            catalog::put_publication(d, ch);
            apply(std::move(ch));
        }
}

const range_desc* ddl::range_named(const ast::qname& n) const
{
    if (n.parts.size() == 2)
    {
        const schema_desc* sd = find_schema(m_cx, n.parts[0]);
        return sd ? m_cur->range_type(sd->id, n.last()) : nullptr;
    }
    if (n.parts.size() != 1)
        return nullptr;
    for (const std::string& p : m_cx.search_path)
        if (const schema_desc* sd = find_schema(m_cx, p))
            if (const range_desc* r = m_cur->range_type(sd->id, n.last()))
                return r;
    return nullptr;
}

bool ddl::create_range(const ast::create_type_statement& s)
{
    // DefineRange's refusals point at nothing.
    if (!s.unknown.empty())
        return fail("42601", "type attribute \"" + s.unknown[0] + "\" not recognized");
    if (!s.subtype)
        return fail("42P17", "type attribute \"subtype\" is required");
    range_desc d;
    d.owner = m_cx.user;
    bool temp = false;
    if (!creation_schema(s.name, d.schema, d.name, temp))
        return false;
    const auto taken = [&](const std::string& name) {
        return m_cur->enum_type(d.schema, name) || m_cur->domain(d.schema, name) || m_cur->range_type(d.schema, name) ||
               m_cur->base_type(d.schema, name) || name_taken(d.schema, name);
    };
    // A shell of the name becomes the range, its OID kept, as DefineRange fills one.
    const base_type_desc* shell = m_cur->base_type(d.schema, d.name);
    if (shell && !shell->shell())
        shell = nullptr;
    if (!shell && taken(d.name))
        return fail("42710", "type \"" + d.name + "\" already exists");
    bool serial = false;
    type_oid serial_type = 0;
    if (!column_type(*s.subtype, d.subtype, serial, serial_type, nullptr))
        return false;
    if (serial)
        return fail("42704", "type \"" + s.subtype->name.last() + "\" does not exist");
    const type_info* sub = type_of(d.subtype.oid);
    if (!sub || sub->cat == category::pseudo)
        return fail("42P17", "range subtype cannot be " + format_type(d.subtype.oid, -1));
    if (!s.canonical.parts.empty())
    {
        // findRangeCanonicalFunction: f(range) returning the range, over the shell made first; here in Lua, which
        // runs where the range is made, as Postgres' C does.
        if (!shell)
            return fail("42P17", "cannot specify a canonical function without a pre-created shell type\nHINT:  Create "
                                 "the type as a shell type, then create its canonicalization function, then do a full "
                                 "CREATE TYPE.");
        const function_desc* fn = nullptr;
        for (const function_desc& f : m_cur->functions())
            if (f.name == s.canonical.last() && f.signature() == std::vector<type_oid>{shell->id})
                fn = &f;
        if (!fn)
            return fail("42883", "function " + s.canonical.last() + "(" + d.name + ") does not exist");
        if (fn->result.oid != shell->id)
            return fail("42P17", "range canonical function " + fn->name + " must return range type");
        if (fn->volatility != 'i')
            return fail("42P17", "range canonical function " + fn->name + " must be immutable");
        if (fn->language != "lua")
            return fail("0A000", "range canonical function " + fn->name + " is in language " + fn->language +
                                     ", and a canonical function here is LANGUAGE lua");
        d.canonical = fn->id;
    }
    if (!s.collation.parts.empty())
    {
        if (!collatable(d.subtype.oid))
            return fail("42809", "range collation specified but subtype does not support collation");
        const collation_desc* c = nullptr;
        for (const std::string& p : s.collation.parts.size() == 2 ? std::vector<std::string>{s.collation.parts[0]}
                                                                  : m_cx.search_path)
            if (const schema_desc* sd = find_schema(m_cx, p); sd && (c = m_cur->collation(sd->id, s.collation.last())))
                break;
        if (!c)
            return fail("42704", "collation \"" + s.collation.last() + "\" for encoding \"UTF8\" does not exist");
        d.collation = c->id;
    }
    else if (collatable(d.subtype.oid))
        d.collation = 100;
    if (!s.subtype_diff.parts.empty())
    {
        // subtype_diff(subtype, subtype) returning double precision, a catalog function or a built-in one.
        const std::vector<type_oid> sig{d.subtype.oid, d.subtype.oid};
        for (const function_desc& f : m_cur->functions())
            if (f.name == s.subtype_diff.last() && f.signature() == sig)
            {
                if (f.result.oid != types::float8)
                    return fail("42P17", "range subtype diff function " + f.name + " must return type double precision",
                                s.loc);
                d.subtype_diff = f.id;
            }
        resolved r;
        db_error ignored;
        if (!d.subtype_diff && resolve_function(s.subtype_diff.last(), sig, r, ignored) && r.func &&
            r.func->args == sig)
        {
            if (r.func->result != types::float8)
                return fail("42P17", "range subtype diff function " + std::string(r.func->name) +
                                         " must return type double precision");
            d.subtype_diff = r.func->oid;
        }
        if (!d.subtype_diff)
            return fail("42883", "function " + s.subtype_diff.last() + "(" + format_type(d.subtype.oid, -1) + ", " +
                                     format_type(d.subtype.oid, -1) + ") does not exist");
    }
    // makeMultirangeTypeName: "range" in the name becomes "multirange", else "_multirange" is added.
    if (!s.multirange_name.parts.empty())
        d.multi_name = s.multirange_name.last();
    else if (const size_t at = d.name.find("range"); at != std::string::npos)
        d.multi_name = d.name.substr(0, at) + "multi" + d.name.substr(at);
    else
        d.multi_name = d.name + "_multirange";
    if (d.multi_name.size() > name_max)
        d.multi_name.resize(name_max);
    if (taken(d.multi_name) || d.multi_name == d.name)
        return fail("42710", "type \"" + d.multi_name + "\" already exists");
    if (shell)
        d.id = shell->id, d.array_id = shell->id | 1;
    else
        std::tie(d.id, d.array_id) = enum_oids();
    std::tie(d.multi_id, d.multi_array_id) = enum_oids(d.id);
    if (!d.id || !d.multi_id)
        return fail("54000", "this database holds as many types as it can");
    std::vector<catalog_change> ch;
    if (shell)
        catalog::drop_base_type(shell->id, ch);
    catalog::put_range(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

const enum_desc* ddl::enum_named(const ast::qname& n) const
{
    if (n.parts.size() == 2)
    {
        const schema_desc* sd = find_schema(m_cx, n.parts[0]);
        return sd ? m_cur->enum_type(sd->id, n.last()) : nullptr;
    }
    if (n.parts.size() != 1)
        return nullptr;
    for (const std::string& p : m_cx.search_path)
        if (const schema_desc* sd = find_schema(m_cx, p))
            if (const enum_desc* e = m_cur->enum_type(sd->id, n.last()))
                return e;
    return nullptr;
}

oid ddl::row_type_oid()
{
    oid db = 0;
    if (m_cx.global)
        if (const database_desc* d = m_cx.global->database(m_cx.database_name))
            db = d->id;
    uint32_t n = static_cast<uint32_t>(m_env.new_oid() % 65535 + 1);
    for (int tries = 0; tries < 65535; ++tries, n = n % 65535 + 1)
        if (!m_cur->by_row_type(row_type_in(db, n)))
            return row_type_in(db, n);
    return 0;
}

std::pair<oid, oid> ddl::enum_oids(oid taken)
{
    // db_types knows a type by its OID alone, for every database of the process: the database's OID is part of it.
    oid db = 0;
    if (m_cx.global)
        if (const database_desc* d = m_cx.global->database(m_cx.database_name))
            db = d->id;
    const oid base = 0x40000000u | ((db % 16383 + 1) << 16);
    oid n = static_cast<oid>(m_env.new_oid() % 32767 + 1);
    for (int tries = 0; tries < 32767; ++tries, n = n % 32767 + 1)
        if (!m_cur->enum_type(base | (n << 1)) && !m_cur->range_type(base | (n << 1)) &&
            !m_cur->base_type(base | (n << 1)) && (base | (n << 1)) != taken)
            return {base | (n << 1), base | (n << 1) | 1};
    return {0, 0};
}

bool ddl::enum_label_fits(const std::string& label, ast::loc_t loc)
{
    if (label.size() <= 63)
        return true;
    return fail("42602", "invalid enum label \"" + label + "\"\nDETAIL:  Labels must be 63 bytes or less.", loc);
}

bool ddl::stored_user(oid id, oid array, const relation_desc*& rel, const column_desc*& col) const
{
    // find_composite_type_dependencies: a column of a relation with rows, or of a composite type one of them holds;
    // the array type's users first, as pg_depend lists the array (made with the type) before any column.
    std::vector<oid> seen;
    const std::function<bool(oid, oid)> walk = [&](oid t, oid a) {
        if (std::find(seen.begin(), seen.end(), t) != seen.end())
            return false;
        seen.push_back(t);
        // A column of a relation with rows, or one of a composite type that some such column holds.
        const auto user = [&](const relation_desc& r, const column_desc& c) {
            if (r.k == relation_desc::kind::table || r.k == relation_desc::kind::materialized_view)
            {
                rel = &r;
                col = &c;
                return true;
            }
            return r.k == relation_desc::kind::composite && walk(row_type_of(r), row_array_of(r));
        };
        for (const oid want : {a, t})
            for (const auto& r : m_cur->relations())
                for (const column_desc& c : r->columns)
                    if (!c.dropped && c.type.oid == want && user(*r, c))
                        return true;
        return false;
    };
    return walk(id, array);
}

std::vector<std::pair<const relation_desc*, std::string>> ddl::type_users(oid id, oid array, const std::string& name,
                                                                         std::vector<oid>* made) const
{
    std::vector<std::pair<const relation_desc*, std::string>> out;
    const auto add = [&](oid by, const relation_desc* r, std::string line) {
        out.emplace_back(r, std::move(line));
        if (made)
            made->push_back(by);
    };
    for (const auto& r : m_cur->relations())
        for (const column_desc& c : r->columns)
            if (!c.dropped && (c.type.oid == id || c.type.oid == array))
                add(r->id, r.get(), "column " + c.name + " of " + relation_kind_name(*r) + " " + r->name +
                                        " depends on type " + name + (c.type.oid == id ? "" : "[]"));
    for (const domain_desc& d : m_cur->domains())
        if (d.base.oid == id || d.base.oid == array)
            add(d.id, nullptr, "type " + d.name + " depends on type " + name + (d.base.oid == id ? "" : "[]"));
    const auto of = [&](type_oid t) { return t && (t == id || t == array); };
    for (const operator_desc& o : m_cur->operators())
        if (of(o.left) || of(o.right) || of(o.result))
            add(o.id, nullptr, operator_text(o) + " depends on type " + name);
    for (const cast_desc& c : m_cur->casts())
        if (of(c.source) || of(c.target))
            add(c.id, nullptr, cast_text(c.source, c.target) + " depends on type " + name);
    for (const opclass_desc& c : m_cur->opclasses())
        if (of(c.type))
            add(c.id, nullptr, "operator class " + c.name + " for access method " + c.method + " depends on type " + name);
    for (const function_desc& f : m_cur->functions())
        if (of(f.result.oid) || std::any_of(f.args.begin(), f.args.end(), [&](const auto& a) { return of(a.type.oid); }))
            add(f.id, nullptr, "function " + function_signature(*m_cur, f, m_cx.search_path) + " depends on type " + name);
    return out;
}

const relation_desc* ddl::composite_named(const ast::qname& n) const
{
    const auto in = [&](const schema_desc* sd) -> const relation_desc* {
        const relation_desc* r = sd ? m_cur->relation(sd->id, n.last()) : nullptr;
        return r && r->k == relation_desc::kind::composite ? r : nullptr;
    };
    if (n.parts.size() == 2)
        return in(find_schema(m_cx, n.parts[0]));
    if (n.parts.size() != 1)
        return nullptr;
    for (const std::string& p : m_cx.search_path)
        if (const schema_desc* sd = find_schema(m_cx, p))
            if (m_cur->relation(sd->id, n.last()))
                return in(sd);
    return nullptr;
}

bool ddl::create_composite(const ast::create_type_statement& s)
{
    relation_desc r;
    bool temp = false;
    if (!creation_schema(s.name, r.schema, r.name, temp))
        return false;
    if (m_cur->enum_type(r.schema, r.name) || m_cur->domain(r.schema, r.name) || m_cur->range_type(r.schema, r.name) ||
        m_cur->base_type(r.schema, r.name) || name_taken(r.schema, r.name))
        return fail("42710", "type \"" + r.name + "\" already exists", s.loc);
    r.k = relation_desc::kind::composite;
    r.owner = m_cx.user;
    r.temporary = temp;
    r.id = m_env.new_oid();
    for (const ast::column_def& a : s.attributes)
    {
        if (r.column(a.name, m_cx.mysql))
            return fail("42701", "column \"" + a.name + "\" specified more than once", a.loc);
        column_desc c;
        c.name = a.name.substr(0, std::min(a.name.size(), name_max));
        c.attnum = static_cast<int16_t>(r.columns.size() + 1);
        bool serial = false;
        type_oid st = 0;
        if (!column_type(a.type, c.type, serial, st, &c.domain))
            return false;
        if (serial)
            return fail("42704", "type \"" + a.type.name.last() + "\" does not exist", a.type.loc);
        if (const domain_desc* d = c.domain ? m_cur->domain(c.domain) : nullptr)
            c.collation = d->collation;
        for (const ast::constraint& k : a.constraints)
        {
            if (k.t != ast::constraint::type::collate)
                return fail("42601", "syntax error at or near \"" + std::string(k.t == ast::constraint::type::not_null
                                                                                    ? "NOT" : "CONSTRAINT") + "\"", k.loc);
            if (!column_collation(k.collation, c.type, c.collation))
                return false;
        }
        r.columns.push_back(std::move(c));
    }
    r.row_type = row_type_oid();
    std::vector<catalog_change> ch;
    catalog::put_relation(r, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::create_type(const ast::create_type_statement& s)
{
    m_out.tag = "CREATE TYPE";
    if (s.composite)
        return create_composite(s);
    if (s.range)
        return create_range(s);
    if (s.shell || s.base)
        return create_base_type(s);
    enum_desc d;
    d.owner = m_cx.user;
    std::string name;
    bool temp = false;
    if (!creation_schema(s.name, d.schema, name, temp))
        return false;
    if (type_taken(d.schema, name))
        return fail("42710", "type \"" + name + "\" already exists", s.loc);
    std::tie(d.id, d.array_id) = enum_oids();
    if (!d.id)
        return fail("54000", "this database holds as many enum types as it can", s.loc);
    for (size_t k = 0; k < s.labels.size(); ++k)
    {
        if (!enum_label_fits(s.labels[k], s.loc))
            return false;
        for (size_t j = 0; j < k; ++j)
            if (s.labels[j] == s.labels[k])
                return fail("23505", "duplicate key value violates unique constraint \"pg_enum_typid_label_index\"\n"
                                     "DETAIL:  Key (enumtypid, enumlabel)=(" + std::to_string(d.id) + ", " + s.labels[k] +
                                     ") already exists.", s.loc);
        d.labels.push_back(s.labels[k]);
        d.positions.push_back(enum_position(k));
    }
    d.name = name;
    std::vector<catalog_change> ch;
    catalog::put_enum(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

const base_type_desc* ddl::base_named(const ast::qname& n) const
{
    if (n.parts.size() == 2)
    {
        const schema_desc* sd = find_schema(m_cx, n.parts[0]);
        return sd ? m_cur->base_type(sd->id, n.last()) : nullptr;
    }
    if (n.parts.size() != 1)
        return nullptr;
    for (const std::string& p : m_cx.search_path)
        if (const schema_desc* sd = find_schema(m_cx, p))
            if (const base_type_desc* b = m_cur->base_type(sd->id, n.last()))
                return b;
    return nullptr;
}

bool ddl::keyable(type_oid t, const std::string& named, ast::loc_t loc)
{
    const base_type_desc* b = m_cur->base_type(t);
    if (!b || b->id != t)
    {
        const int fit = named.empty() ? 1 : btree_class_fit(*m_cur, named, t);
        if (fit == 0)
            return fail("42704", "operator class \"" + named + "\" does not exist for access method \"btree\"", loc);
        if (fit < 0)
            return fail("42804", "operator class \"" + named + "\" does not accept data type " +
                                     format_type(*m_cur, t, -1, m_cx.search_path), loc);
        return true;
    }
    const std::string tn = format_type(*m_cur, t, -1, m_cx.search_path);
    const opclass_desc* c = m_cur->default_opclass(t, "btree");
    if (!c)
        return fail("42704", "data type " + tn + " has no default operator class for access method \"btree\"\nHINT:  "
                             "You must specify an operator class for the index or define a default operator class for "
                             "the data type.", loc);
    if (!named.empty() && named != c->name)
        return fail("0A000", "an index orders type " + tn + " by its default operator class " + c->name + " alone", loc);
    if (!c->function_of(99))
        return fail("0A000", "operator class " + c->name + " orders type " + tn + " by a comparison alone\nHINT:  An "
                             "index here keeps a key whose bytes order as the type does: give the class FUNCTION 99, a "
                             "function from " + tn + " to bytea.", loc);
    return true;
}

bool ddl::create_base_type(const ast::create_type_statement& s)
{
    base_type_desc d;
    std::string name;
    bool temp = false;
    if (!creation_schema(s.name, d.schema, name, temp))
        return false;
    const base_type_desc* shell = m_cur->base_type(d.schema, name);
    const bool other = m_cur->enum_type(d.schema, name) || m_cur->domain(d.schema, name) ||
                       m_cur->range_type(d.schema, name) || name_taken(d.schema, name);
    if (s.shell)
    {
        if (shell || other)
            return fail("42710", "type \"" + name + "\" already exists", s.loc);
        d.name = name;
        d.owner = m_cx.user;
        std::tie(d.id, std::ignore) = enum_oids();
        if (!d.id)
            return fail("54000", "this database holds as many user types as it can", s.loc);
        std::vector<catalog_change> ch;
        catalog::put_base_type(d, ch);
        apply(std::move(ch));
        m_out.view = m_cur;
        return true;
    }
    // DefineType: a superuser's alone, over a shell or a new name; its parameters read before any is checked.
    if (!who().superuser)
        return fail("42501", "must be superuser to create a base type", s.loc);
    if ((shell && !shell->shell()) || other)
        return fail("42710", "type \"" + name + "\" already exists", s.loc);
    if (!shell)
        return fail("42704", "type \"" + name + "\" does not exist\nHINT:  Create the type as a shell type, then create "
                             "its I/O functions, then do a full CREATE TYPE.", s.loc);
    d = *shell;
    std::map<std::string, const ast::create_type_statement::base_param*> given;
    static constexpr std::string_view known[] = {"like", "internallength", "input", "output", "receive", "send",
                                                 "typmod_in", "typmod_out", "analyze", "subscript", "category",
                                                 "preferred", "default", "element", "delimiter", "passedbyvalue",
                                                 "alignment", "storage", "collatable"};
    for (const auto& p : s.params)
    {
        std::string k = p.name;
        for (char& c : k)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (std::find(std::begin(known), std::end(known), k) == std::end(known))
        {
            notice("WARNING:  type attribute \"" + p.name + "\" not recognized");
            continue;
        }
        if (!given.emplace(k, &p).second)
            return fail("42601", "conflicting or redundant options", p.loc);
    }
    const auto param = [&](std::string_view k) -> const ast::create_type_statement::base_param* {
        const auto it = given.find(std::string(k));
        return it == given.end() ? nullptr : it->second;
    };
    const auto truth = [](const ast::create_type_statement::base_param& p) {
        std::string v = p.text;
        for (char& c : v)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return !p.has_value || v == "true" || v == "on" || v == "1";
    };
    if (const auto* p = param("like"))
    {
        type_ref t;
        ast::type_name tn;
        tn.name = p->q;
        tn.loc = p->loc;
        if (!function_type(tn, t))
            return false;
        const type_info* ti = type_of(t.oid);
        d.length = ti ? ti->length : -1;
        d.by_value = ti && ti->rep != phys::bytes && ti->length > 0 && ti->length <= 8;
    }
    if (const auto* p = param("internallength"))
    {
        std::string v = p->text;
        for (char& c : v)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        int n = 0;
        if (v == "variable")
            d.length = -1;
        else if (std::from_chars(v.data(), v.data() + v.size(), n).ec == std::errc{} && n > 0 && n <= 32767)
            d.length = static_cast<int16_t>(n);
        else
            return fail("42601", "invalid value for \"internallength\": \"" + p->text + "\"", p->loc);
    }
    if (const auto* p = param("category"))
    {
        if (p->text.empty() || static_cast<unsigned char>(p->text[0]) < 32 || static_cast<unsigned char>(p->text[0]) > 126)
            return fail("22023", "invalid type category \"" + p->text + "\": must be simple ASCII", p->loc);
        d.category = p->text[0];
    }
    if (const auto* p = param("preferred"))
        d.preferred = truth(*p);
    if (const auto* p = param("default"))
        d.default_ = p->text;
    if (const auto* p = param("element"))
    {
        type_ref t;
        ast::type_name tn;
        tn.name = p->q;
        tn.loc = p->loc;
        if (!function_type(tn, t))
            return false;
        if (const type_info* ti = type_of(t.oid); !ti || ti->cat == category::pseudo)
            return fail("42804", "array element type cannot be " + format_type(*m_cur, t.oid, -1, m_cx.search_path));
        d.element = t.oid;
    }
    if (const auto* p = param("delimiter"))
        d.delimiter = p->text.empty() ? ',' : p->text[0];
    if (const auto* p = param("passedbyvalue"))
        d.by_value = truth(*p);
    if (const auto* p = param("alignment"))
    {
        const std::string& a = p->text;
        if (a == "double" || a == "float8" || a == "pg_catalog.float8")
            d.align = 'd';
        else if (a == "int4" || a == "pg_catalog.int4")
            d.align = 'i';
        else if (a == "int2" || a == "pg_catalog.int2")
            d.align = 's';
        else if (a == "char" || a == "pg_catalog.bpchar")
            d.align = 'c';
        else
            return fail("22023", "alignment \"" + a + "\" not recognized", p->loc);
    }
    if (const auto* p = param("storage"))
    {
        const std::string& a = p->text;
        if (a == "plain")
            d.storage = 'p';
        else if (a == "external")
            d.storage = 'e';
        else if (a == "extended")
            d.storage = 'x';
        else if (a == "main")
            d.storage = 'm';
        else
            return fail("22023", "storage \"" + a + "\" not recognized", p->loc);
    }
    if (const auto* p = param("collatable"))
        d.collatable = truth(*p);
    const auto* input = param("input");
    const auto* output = param("output");
    if (!input)
        return fail("42P17", "type input function must be specified");
    if (!output)
        return fail("42P17", "type output function must be specified");
    // findTypeInputFunction and findTypeOutputFunction: name(cstring) returning the type, name(type) returning cstring.
    const auto io = [&](const ast::create_type_statement::base_param& p, type_oid arg, type_oid result,
                        const char* what, oid& out) {
        const std::vector<type_oid> sig{arg};
        int matches = 0;
        const function_desc* f = find_function(*m_cur, m_cx.search_path, p.q.parts, &sig, matches);
        std::string written;
        for (const std::string& part : p.q.parts)
            written += (written.empty() ? "" : ".") + part;
        if (!f)
            return fail("42883", "function " + written + "(" + format_type(*m_cur, arg, -1, m_cx.search_path) +
                                     ") does not exist");
        if (f->result.oid != result)
            return fail("42P17", std::string("type ") + what + " function " + written + " must return type " +
                                     format_type(*m_cur, result, -1, m_cx.search_path));
        if (f->volatility == 'v')
            notice(std::string("WARNING:  type ") + what + " function " + written + " should not be volatile");
        if (!f->lua())
            return fail("0A000", std::string("type ") + what + " function " + written + " is LANGUAGE " + f->language +
                                     "\nHINT:  The sql runtime runs a base type's functions in LANGUAGE lua.");
        out = f->id;
        return true;
    };
    if (!io(*input, types::cstring, d.id, "input", d.input) || !io(*output, d.id, types::cstring, "output", d.output))
        return false;
    for (const char* k : {"receive", "send", "typmod_in", "typmod_out", "analyze", "subscript"})
        if (const auto* p = param(k))
            return fail("0A000", std::string("type attribute \"") + k + "\" is not supported\nHINT:  A base type is "
                                 "sent and received in its text form here.", p->loc);
    d.array_id = d.id | 1;
    std::vector<catalog_change> ch;
    catalog::put_base_type(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::create_opclass(const ast::create_opclass_statement& s)
{
    m_out.tag = "CREATE OPERATOR CLASS";
    opclass_desc d;
    bool temp = false;
    if (!creation_schema(s.name, d.schema, d.name, temp))
        return false;
    // DefineOpClass: the access method, then the superuser, then the type, then each item in its order.
    static constexpr std::string_view methods[] = {"btree", "hash", "gist", "gin", "spgist", "brin"};
    if (std::find(std::begin(methods), std::end(methods), s.method) == std::end(methods))
        return fail("42704", "access method \"" + s.method + "\" does not exist");
    if (!who().superuser)
        return fail("42501", "must be superuser to create an operator class");
    if (s.method != "btree" && s.method != "gist")
        return fail("0A000", "operator classes for access method \"" + s.method + "\" are not supported yet");
    const bool gist_class = s.method == "gist";
    d.method = s.method;
    d.owner = m_cx.user;
    d.is_default = s.is_default;
    d.family = s.family.parts.empty() ? d.name : s.family.last();
    type_ref t;
    if (!function_type(s.type, t))
        return false;
    d.type = t.oid;
    const std::string tname = format_type(*m_cur, t.oid, -1, m_cx.search_path);
    // A GiST class in Lua keys a base type by values of that type, which its functions take and give.
    const base_type_desc* base = m_cur->base_type(t.oid);
    if (gist_class && (!base || base->shell()))
        return fail("0A000", "operator classes for access method \"gist\" are supported for base types CREATE TYPE made",
                    s.loc);
    for (const auto& it : s.items)
    {
        using W = ast::create_opclass_statement::item::what;
        if (it.k == W::storage)
        {
            type_ref st;
            if (!function_type(it.storage, st))
                return false;
            if (st.oid != t.oid && !gist_class)
                return fail("42P17", "storage type cannot be different from data type for access method \"btree\"");
            if (st.oid != t.oid)
                return fail("0A000", "a GiST class in Lua keys its type by values of that type: STORAGE is " + tname);
            continue;
        }
        if (it.k == W::op)
        {
            if (it.number < 1 || (!gist_class && it.number > 5))
                return fail("42P17", "invalid operator number " + std::to_string(it.number) +
                                         ", must be between 1 and 5");
            if (it.order_by && !gist_class)
                return fail("42P17", "access method \"btree\" does not support ordering operators");
            type_oid l = t.oid, r = t.oid;
            if (it.types && (!operator_type((*it.types)[0], l) || !operator_type((*it.types)[1], r)))
                return false;
            const operator_desc* o = operator_named(it.name, l, r);
            if (!o || !o->function)
                return fail("42883", "operator does not exist: " + format_type(*m_cur, l, -1, m_cx.search_path) + " " +
                                         it.name.last() + " " + format_type(*m_cur, r, -1, m_cx.search_path));
            if (o->result != types::bool_ && !it.order_by)
                return fail("42P17", "index operators must return boolean");
            if (it.order_by && o->result != types::float8)
                return fail("0A000", "an ordering operator of a GiST class in Lua returns double precision");
            if (it.order_by)
                d.ordering.push_back(static_cast<int16_t>(it.number));
            for (const auto& [k, x] : d.operators)
                if (k == it.number)
                    return fail("42710", "operator " + std::to_string(it.number) + "(" + tname + "," + tname +
                                             ") appears more than once");
            d.operators.emplace_back(static_cast<int16_t>(it.number), o->id);
            continue;
        }
        // FUNCTION 1 is btree's comparison; 99 is the sql runtime's own, the key whose bytes order as the type.
        if (!gist_class && it.number != 99 && (it.number < 1 || it.number > 6))
            return fail("42P17", "invalid function number " + std::to_string(it.number) + ", must be between 1 and 6");
        if (gist_class && (it.number < 1 || it.number > 11))
            return fail("42P17", "invalid function number " + std::to_string(it.number) + ", must be between 1 and 11");
        std::vector<type_oid> sig;
        if (it.types)
            for (const ast::type_name& tn : *it.types)
            {
                type_ref a;
                if (!function_type(tn, a))
                    return false;
                sig.push_back(a.oid);
            }
        int matches = 0;
        const function_desc* f = find_function(*m_cur, m_cx.search_path, it.name.parts, it.types ? &sig : nullptr, matches);
        if (!f)
        {
            if (matches > 1)
                return fail("42725", "function name \"" + it.name.last() + "\" is not unique");
            std::string args;
            for (const type_oid a : sig)
                args += (args.empty() ? "" : ", ") + format_type(*m_cur, a, -1, m_cx.search_path);
            return fail("42883", "function " + it.name.last() + "(" + args + ") does not exist");
        }
        if (gist_class)
        {
            // GiST's support functions over values of the type, in Lua: Postgres' take its internal structures.
            const type_oid T = t.oid, A = base->array_id;
            struct shape
            {
                int number;
                std::vector<type_oid> args;
                type_oid result;
                const char* what;
            };
            const shape shapes[] = {{1, {T, T, types::int2, types::bool_}, types::bool_,
                                     "consistent(key, query, strategy, leaf) returns boolean"},
                                    {2, {T, T}, T, "union(a, b) returns the type"},
                                    {5, {T, T}, types::float8, "penalty(key, new) returns double precision"},
                                    {6, {A}, types::int4_array, "picksplit(keys[]) returns integer[], 1 for each key moved right"},
                                    {7, {T, T}, types::bool_, "same(a, b) returns boolean"},
                                    {8, {T, T}, types::float8, "distance(key, query) returns double precision"}};
            const shape* sh = nullptr;
            for (const shape& x : shapes)
                if (x.number == it.number)
                    sh = &x;
            if (!sh)
                return fail("0A000", "gist support function " + std::to_string(it.number) + " is not supported\nHINT:  The "
                                     "sql runtime takes 1 consistent, 2 union, 5 penalty, 6 picksplit, 7 same and 8 distance.");
            if (f->signature() != sh->args || f->result.oid != sh->result)
                return fail("42P17", "gist support function " + std::to_string(it.number) + " of a class in Lua is " +
                                         sh->what + " over " + tname);
        }
        else if (it.number == 1)
        {
            if (f->signature().size() != 2)
                return fail("42P17", "ordering comparison functions must have two arguments");
            if (f->result.oid != types::int4)
                return fail("42P17", "ordering comparison functions must return integer");
        }
        else if (it.number == 99)
        {
            if (f->signature() != std::vector<type_oid>{t.oid})
                return fail("42P17", "a sort key function (99) takes one argument of type " + tname);
            if (f->result.oid != types::bytea)
                return fail("42P17", "a sort key function (99) must return bytea");
        }
        else
            return fail("0A000", "btree support function " + std::to_string(it.number) + " is not supported\nHINT:  The "
                                 "sql runtime takes FUNCTION 1 (the comparison) and its own 99 (a sort key).");
        if (it.number <= 99 && (!f->lua()))
            return fail("0A000", "function " + f->name + " of operator class " + d.name + " is LANGUAGE " + f->language +
                                     (gist_class ? "\nHINT:  The sql runtime runs a GiST class's functions in LANGUAGE lua."
                                                 : "\nHINT:  The sql runtime orders a type by functions in LANGUAGE lua."));
        for (const auto& [k, x] : d.functions)
            if (k == it.number)
                return fail("42710", "function " + std::to_string(it.number) + "(" + tname + "," + tname +
                                         ") appears more than once");
        d.functions.emplace_back(static_cast<int16_t>(it.number), f->id);
    }
    if (gist_class)
        for (const int16_t need : {1, 2, 5, 6, 7})
            if (!d.function_of(need))
                return fail("42P17", "operator class \"" + d.name + "\" of access method gist is missing support function " +
                                         std::to_string(need));
    if (gist_class && !d.ordering.empty() && !d.function_of(8))
        return fail("42P17", "operator class \"" + d.name + "\" of access method gist has an ordering operator and no "
                             "distance function (8)");
    if (m_cur->opclass(d.schema, d.name, d.method))
        return fail("42710", "operator class \"" + d.name + "\" for access method \"" + d.method + "\" already exists");
    if (d.is_default)
        if (const opclass_desc* c = m_cur->default_opclass(d.type, d.method))
            return fail("42710", "could not make operator class \"" + d.name + "\" be default for type " + tname +
                                     "\nDETAIL:  Operator class \"" + c->name + "\" already is the default.");
    // A built-in type keeps its own order: the class names it alone.
    d.id = m_env.new_oid();
    std::vector<catalog_change> ch;
    catalog::put_opclass(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::drop_opclasses(const ast::drop_statement& s)
{
    const ast::qname& n = s.names[0];
    const std::string method = s.on.parts.empty() ? std::string() : s.on.parts[0];
    const opclass_desc* c = nullptr;
    if (n.parts.size() == 2)
    {
        if (const schema_desc* sd = find_schema(m_cx, n.parts[0]))
            c = m_cur->opclass(sd->id, n.last(), method);
    }
    else
        for (const std::string& p : m_cx.search_path)
            if (const schema_desc* sd = find_schema(m_cx, p); sd && (c = m_cur->opclass(sd->id, n.last(), method)))
                break;
    if (!c)
    {
        static constexpr std::string_view methods[] = {"btree", "hash", "gist", "gin", "spgist", "brin"};
        if (std::find(std::begin(methods), std::end(methods), method) == std::end(methods))
            return fail("42704", "access method \"" + method + "\" does not exist");
        if (s.if_exists)
        {
            notice("operator class \"" + n.last() + "\" does not exist for access method \"" + method + "\", skipping");
            m_out.view = m_cur;
            return true;
        }
        return fail("42704", "operator class \"" + n.last() + "\" does not exist for access method \"" + method + "\"");
    }
    if (!must_own(c->owner, "operator class", c->name))
        return false;
    // An index whose parts the class orders depends on it, and goes with it under CASCADE.
    const opclass_desc cls = *c;
    std::vector<std::pair<oid, std::string>> users;
    for (const auto& r : m_cur->relations())
        for (const index_desc& x : r->indexes)
            for (size_t i = 0; i < x.columns.size(); ++i)
            {
                const auto col = std::find_if(r->columns.begin(), r->columns.end(),
                                              [&](const column_desc& k) { return k.attnum == x.columns[i]; });
                const std::string named = i < x.opclass.size() ? x.opclass[i] : std::string();
                if (x.columns[i] && col != r->columns.end() && col->type.oid == cls.type && x.method.empty() &&
                    (named.empty() ? cls.is_default : named == cls.name))
                {
                    users.emplace_back(r->id, x.name);
                    break;
                }
            }
    if (!users.empty() && !s.cascade)
    {
        std::string detail;
        for (const auto& u : users)
            detail += (detail.empty() ? "" : "\n") + std::string("index ") + u.second + " depends on operator class " + cls.name +
                      " for access method " + cls.method;
        return fail("2BP01", "cannot drop operator class " + cls.name + " for access method " + cls.method +
                                 " because other objects depend on it\nDETAIL:  " + detail +
                                 "\nHINT:  Use DROP ... CASCADE to drop the dependent objects too.");
    }
    for (const auto& [rel, ix] : users)
    {
        const relation_desc* r = m_cur->relation(rel);
        if (!r)
            continue;
        relation_desc copy = *r;
        notice("drop cascades to index " + ix);
        for (const index_desc& x : copy.indexes)
            if (x.name == ix)
                m_out.dropped.push_back(x.tree);
        std::erase_if(copy.indexes, [&](const index_desc& x) { return x.name == ix; });
        put(copy);
    }
    std::vector<catalog_change> ch;
    catalog::drop_opclass(cls.id, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::alter_type(const ast::alter_type_statement& s)
{
    using A = ast::alter_type_statement::action;
    m_out.tag = "ALTER TYPE";
    const enum_desc* found = enum_named(s.name);
    if (!found)
    {
        if (const type_info* t = s.name.parts.size() == 1 ? type_by_name(s.name.last()) : nullptr)
            return fail("42809", format_type(t->oid, -1) + " is not an enum");
        return fail("42704", "type \"" + s.name.last() + "\" does not exist");
    }
    enum_desc d = *found;
    const auto label_at = [&](const std::string& l) -> ptrdiff_t {
        const auto it = std::find(d.labels.begin(), d.labels.end(), l);
        return it == d.labels.end() ? -1 : it - d.labels.begin();
    };
    switch (s.act)
    {
    case A::add_value:
    {
        if (!enum_label_fits(s.value, s.loc))
            return false;
        if (label_at(s.value) >= 0)
        {
            if (s.if_not_exists)
            {
                notice("enum label \"" + s.value + "\" already exists, skipping");
                m_out.view = m_cur;
                return true;
            }
            return fail("42710", "enum label \"" + s.value + "\" already exists", s.loc);
        }
        // The new label's datum lies between its neighbours', so no stored value or index key changes.
        int64_t lo = d.positions.empty() ? 0 : d.positions.back(), hi = lo + 2 * 65536;
        size_t at = d.labels.size();
        if (!s.neighbor.empty())
        {
            const ptrdiff_t k = label_at(s.neighbor);
            if (k < 0)
                return fail("22023", "\"" + s.neighbor + "\" is not an existing enum label", s.loc);
            at = static_cast<size_t>(k) + (s.after ? 1 : 0);
            lo = at > 0 ? d.positions[at - 1] : int64_t{INT32_MIN};
            hi = at < d.positions.size() ? d.positions[at] : int64_t{INT32_MAX};
        }
        hi = std::min<int64_t>(hi, INT32_MAX);
        if (hi - lo < 2)
            return fail("0A000", "enum " + d.name + " has no room for another label at that place\nHINT:  The sql "
                                 "runtime keeps each label's stored value; make the type again to renumber it.", s.loc);
        d.labels.insert(d.labels.begin() + static_cast<ptrdiff_t>(at), s.value);
        d.positions.insert(d.positions.begin() + static_cast<ptrdiff_t>(at), static_cast<int32_t>(lo + (hi - lo) / 2));
        m_out.added_labels.emplace_back(d.id, s.value);
        break;
    }
    case A::rename_value:
    {
        const ptrdiff_t k = label_at(s.value);
        if (k < 0)
            return fail("22023", "\"" + s.value + "\" is not an existing enum label", s.loc);
        if (s.new_name != s.value && label_at(s.new_name) >= 0)
            return fail("42710", "enum label \"" + s.new_name + "\" already exists", s.loc);
        if (!enum_label_fits(s.new_name, s.loc))
            return false;
        d.labels[static_cast<size_t>(k)] = s.new_name;
        break;
    }
    case A::rename:
        if (s.new_name != d.name && type_taken(d.schema, s.new_name))
            return fail("42710", "type \"" + s.new_name + "\" already exists in schema \"" + schema_of(d.schema) +
                                     "\"", s.loc);
        d.name = s.new_name;
        break;
    case A::owner:
    {
        std::string to;
        if (!role_name(*s.owner, to, false))
            return false;
        if (to == d.owner)
        {
            m_out.view = m_cur;
            return true;
        }
        const principal p = who();
        if (!p.superuser)
        {
            if (!must_own(d.owner, "type", d.name))
                return false;
            if (!member_of(rcat(), p.user, to, false))
                return fail("42501", "must be able to SET ROLE \"" + to + "\"");
        }
        d.owner = to;
        break;
    }
    case A::set_schema:
    {
        const schema_desc* sc = find_schema(m_cx, s.new_name);
        if (!sc)
            return fail("3F000", "schema \"" + s.new_name + "\" does not exist", s.loc);
        if (sc->id == d.schema)
        {
            m_out.view = m_cur;
            return true;
        }
        if (type_taken(sc->id, d.name))
            return fail("42710", "type \"" + d.name + "\" already exists in schema \"" + sc->name + "\"", s.loc);
        if (!may_create_in(*sc, s.loc))
            return false;
        d.schema = sc->id;
        break;
    }
    }
    std::vector<catalog_change> ch;
    catalog::put_enum(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::drop_type_users(oid id, oid array, const std::string& what, const std::string& name, bool cascade,
                          ast::loc_t loc)
{
    // Postgres reports what depends on the type last found first; a base type's dependents in the order they were made.
    std::vector<oid> made;
    auto users = type_users(id, array, name, &made);
    if (const base_type_desc* b = m_cur->base_type(id); b && b->id == id)
    {
        std::vector<size_t> order(users.size());
        std::iota(order.begin(), order.end(), size_t{0});
        std::stable_sort(order.begin(), order.end(), [&](size_t x, size_t y) { return made[x] < made[y]; });
        std::vector<std::pair<const relation_desc*, std::string>> sorted;
        for (const size_t k : order)
            sorted.push_back(std::move(users[k]));
        users = std::move(sorted);
    }
    else
        std::reverse(users.begin(), users.end());
    if (!users.empty() && !cascade)
    {
        std::string detail;
        for (const auto& u : users)
            detail += (detail.empty() ? "" : "\n") + u.second;
        return fail("2BP01", "cannot drop " + what + " because other objects depend on it\nDETAIL:  " + detail +
                                 "\nHINT:  Use DROP ... CASCADE to drop the dependent objects too.", loc);
    }
    std::set<oid> done;
    for (const auto& u : users)
    {
        notice("drop cascades to " + u.second.substr(0, u.second.find(" depends on ")));
        if (!u.first && (u.second.starts_with("operator ") || u.second.starts_with("cast from ")))
        {
            if (!drop_operator_users(0, id, array))
                return false;
            continue;
        }
        if (!u.first && u.second.starts_with("function "))
        {
            // The functions over the type go, and the operators and casts that call them.
            const auto of = [&](type_oid t) { return t == id || t == array; };
            std::vector<oid> fns;
            for (const function_desc& f : m_cur->functions())
                if (of(f.result.oid) || std::any_of(f.args.begin(), f.args.end(), [&](const auto& a) { return of(a.type.oid); }))
                    fns.push_back(f.id);
            for (const oid f : fns)
            {
                // The type's own lines already named the operators and casts over it.
                if (!drop_operator_users(f, 0, 0, false))
                    return false;
                std::vector<catalog_change> fch;
                catalog::drop_function(f, fch);
                apply(std::move(fch));
            }
            continue;
        }
        if (!u.first)
        {
            const std::string dn = u.second.substr(5, u.second.find(" depends on ") - 5);
            for (const domain_desc& dd : m_cur->domains())
                if (dd.name == dn && (dd.base.oid == id || dd.base.oid == array))
                {
                    std::vector<catalog_change> dch;
                    catalog::drop_domain(dd.id, dch);
                    apply(std::move(dch));
                    break;
                }
            continue;
        }
        if (!done.insert(u.first->id).second)
            continue;
        const relation_desc* now = m_cur->relation(u.first->id);
        if (!now)
            continue;
        if (now->k == relation_desc::kind::composite)
        {
            // A composite type loses the attributes, as ALTER TYPE ... DROP ATTRIBUTE does.
            relation_desc c = *now;
            for (column_desc& col : c.columns)
                if (!col.dropped && (col.type.oid == id || col.type.oid == array))
                {
                    col.dropped = true;
                    col.name = "........pg.dropped." + std::to_string(col.attnum) + "........";
                }
            std::vector<catalog_change> cch;
            catalog::put_relation(c, cch);
            apply(std::move(cch));
            continue;
        }
        if (now->k != relation_desc::kind::table)
        {
            std::set<oid> gone;
            const relation_desc copy = *now;
            if (!drop_relation(copy, true, gone))
                return false;
            continue;
        }
        // A table loses the columns, as ALTER TABLE ... DROP COLUMN ... CASCADE takes them.
        ast::alter_table_statement a;
        a.loc = loc;
        a.name.parts = {schema_of(now->schema), now->name};
        a.name.loc = loc;
        for (const column_desc& c : now->columns)
            if (!c.dropped && (c.type.oid == id || c.type.oid == array))
            {
                ast::alter_table_cmd cmd;
                cmd.t = ast::alter_table_cmd::type::drop_column;
                cmd.name = c.name;
                cmd.cascade = true;
                a.cmds.push_back(std::move(cmd));
            }
        const std::string tag = m_out.tag;
        if (!alter_table(a))
            return false;
        m_out.tag = tag;
    }
    return true;
}

bool ddl::drop_base(const base_type_desc& b, bool cascade)
{
    const base_type_desc d = b;
    if (!drop_type_users(d.id, d.array_id, "type " + d.name, d.name, cascade, 0))
        return false;
    std::vector<catalog_change> ch;
    catalog::drop_base_type(d.id, ch);
    apply(std::move(ch));
    return true;
}

bool ddl::drop_type(const ast::qname& n, bool if_exists, bool cascade)
{
    if (const base_type_desc* b = base_named(n))
        return drop_base(*b, cascade);
    if (const range_desc* rg = range_named(n))
    {
        if (n.last() != rg->name)
            return fail("2BP01", "cannot drop type " + rg->multi_name + " because type " + rg->name +
                                     " requires it\nHINT:  You can drop type " + rg->name + " instead.");
        const range_desc d = *rg;
        if (!drop_type_users(d.multi_id, d.multi_array_id, "type " + d.multi_name, d.multi_name, cascade, 0) ||
            !drop_type_users(d.id, d.array_id, "type " + d.name, d.name, cascade, 0))
            return false;
        std::vector<catalog_change> ch;
        catalog::drop_range(d.id, ch);
        apply(std::move(ch));
        return true;
    }
    const enum_desc* e = enum_named(n);
    const relation_desc* comp = e ? nullptr : composite_named(n);
    if (!e && !comp)
    {
        // A table's or a view's row type goes with its relation alone.
        const relation_desc* owner = nullptr;
        for (const std::string& p : n.parts.size() == 2 ? std::vector<std::string>{n.parts[0]} : m_cx.search_path)
            if (const schema_desc* sd = find_schema(m_cx, p))
                if ((owner = m_cur->relation(sd->id, n.last())))
                    break;
        if (owner && has_row_type(*owner))
            return fail("2BP01", "cannot drop type " + owner->name + " because " + relation_kind_name(*owner) + " " +
                                     owner->name + " requires it\nHINT:  You can drop " + relation_kind_name(*owner) +
                                     " " + owner->name + " instead.", n.loc);
        if (if_exists)
        {
            notice("type \"" + n.last() + "\" does not exist, skipping");
            return true;
        }
        if (const type_info* t = n.parts.size() == 1 ? type_by_name(n.last()) : nullptr)
            return fail("2BP01", "cannot drop type " + format_type(t->oid, -1) +
                                     " because it is required by the database system", n.loc);
        return fail("42704", "type \"" + n.last() + "\" does not exist", n.loc);
    }
    enum_desc d;
    if (e)
        d = *e;
    else
    {
        d.id = row_type_of(*comp);
        d.array_id = row_array_of(*comp);
        d.name = comp->name;
    }
    const relation_desc comp_copy = comp ? *comp : relation_desc{};
    if (!drop_type_users(d.id, d.array_id, "type " + d.name, d.name, cascade, 0))
        return false;
    std::vector<catalog_change> ch;
    if (comp)
        catalog::drop_relation(comp_copy, ch);
    else
        catalog::drop_enum(d.id, ch);
    apply(std::move(ch));
    return true;
}

const domain_desc* ddl::domain_named(const ast::qname& n) const
{
    if (n.parts.size() == 2)
    {
        const schema_desc* sd = find_schema(m_cx, n.parts[0]);
        return sd ? m_cur->domain(sd->id, n.last()) : nullptr;
    }
    if (n.parts.size() != 1)
        return nullptr;
    for (const std::string& p : m_cx.search_path)
        if (const schema_desc* sd = find_schema(m_cx, p))
            if (const domain_desc* d = m_cur->domain(sd->id, n.last()))
                return d;
    return nullptr;
}

std::vector<std::pair<const relation_desc*, const column_desc*>> ddl::domain_columns(oid id) const
{
    std::vector<std::pair<const relation_desc*, const column_desc*>> out;
    for (const auto& r : m_cur->relations())
        for (const column_desc& c : r->columns)
            if (!c.dropped && c.domain == id)
                out.emplace_back(r.get(), &c);
    return out;
}

bool ddl::domain_check(const domain_desc& d, const ast::expr& e)
{
    bound::expr_ptr b;
    bind_error be;
    if (!bind_expression(e, domain_value_relation(d), m_cx, type_ref{types::bool_, -1}, b, be, expression_kind::check))
    {
        m_err = be;
        return false;
    }
    return true;
}

bool ddl::create_domain(const ast::create_domain_statement& s)
{
    m_out.tag = "CREATE DOMAIN";
    domain_desc d;
    std::string name;
    bool temp = false;
    if (!creation_schema(s.name, d.schema, name, temp))
        return false;
    if (type_taken(d.schema, name))
        return fail("42710", "type \"" + name + "\" already exists", s.loc);
    d.name = name;
    d.owner = m_cx.user;
    oid inner = 0;
    if (!m_binder.type_of_name(s.type, d.base, &inner, &d.base_domain))
        return false;
    if (inner)
        return fail("0A000", "a domain over a domain is not supported yet", s.type.loc);
    std::tie(d.id, d.array_id) = enum_oids();
    if (!d.id)
        return fail("54000", "this database holds as many user types as it can", s.loc);
    bool said_null = false;
    // Postgres' ChooseConstraintName for a domain: <domain>_<what>, then a number until it is free.
    std::set<std::string> taken;
    const auto pick = [&](const std::string& given, const std::string& what) {
        std::string n = given;
        if (n.empty())
        {
            n = name.substr(0, std::min(name.size(), name_max - what.size() - 1)) + "_" + what;
            for (int k = 1; taken.contains(n); ++k)
                n = name + "_" + what + std::to_string(k);
        }
        taken.insert(n);
        return n;
    };
    for (const ast::constraint& k : s.constraints)
        switch (k.t)
        {
        case ast::constraint::type::not_null:
            if (said_null)
                return fail("42601", "conflicting NULL/NOT NULL constraints", k.loc);
            d.not_null = true;
            if (!d.not_null_id)
            {
                d.not_null_id = m_env.new_oid();
                d.not_null_name = pick(k.name, "not_null");
            }
            break;
        case ast::constraint::type::null:
            if (d.not_null)
                return fail("42601", "conflicting NULL/NOT NULL constraints", k.loc);
            said_null = true;
            break;
        case ast::constraint::type::default_:
            if (d.default_sql)
                return fail("42601", "multiple default expressions", k.loc);
            d.default_sql = default_text(*k.e, d.base, *m_cur);
            break;
        case ast::constraint::type::collate:
            if (!column_collation(k.collation, d.base, d.collation))
                return false;
            break;
        case ast::constraint::type::check:
        {
            if (k.no_inherit)
                return fail("42P17", "check constraints for domains cannot be marked NO INHERIT", k.loc);
            if (!domain_check(d, *k.e))
                return false;
            domain_desc::check c;
            c.id = m_env.new_oid();
            c.name = pick(k.name, "check");
            c.sql = ast::to_sql(*k.e);
            d.checks.push_back(std::move(c));
            break;
        }
        case ast::constraint::type::unique: return fail("42601", "unique constraints not possible for domains", k.loc);
        case ast::constraint::type::primary_key:
            return fail("42601", "primary key constraints not possible for domains", k.loc);
        case ast::constraint::type::foreign_key:
            return fail("42601", "foreign key constraints not possible for domains", k.loc);
        case ast::constraint::type::exclude:
            return fail("42601", "exclusion constraints not possible for domains", k.loc);
        default: return fail("42601", "this constraint is not possible for domains", k.loc);
        }
    if (d.default_sql)
    {
        // The default must take the base type, as a column's must.
        bound::expr_ptr b;
        bind_error be;
        if (!bind_expression(*d.default_sql, domain_value_relation(d), m_cx, d.base, b, be,
                             expression_kind::column_default))
        {
            m_err = be;
            return false;
        }
    }
    std::vector<catalog_change> ch;
    catalog::put_domain(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::alter_domain(const ast::alter_domain_statement& s)
{
    using A = ast::alter_domain_statement::action;
    m_out.tag = "ALTER DOMAIN";
    const domain_desc* found = domain_named(s.name);
    if (!found)
        return fail("42704", "type \"" + s.name.last() + "\" does not exist", s.name.loc);
    if (!must_own(found->owner, "type", found->name))
        return false;
    domain_desc d = *found;
    const auto users = domain_columns(d.id);
    const auto find_check = [&](const std::string& n) {
        return std::find_if(d.checks.begin(), d.checks.end(), [&](const domain_desc::check& c) { return c.name == n; });
    };
    // A new NOT NULL or CHECK holds for the rows there are: each column of the domain is checked, as a table's is.
    bool array_users = false;
    const auto validate = [&](bool not_null, const std::string& check_sql) {
        for (const auto& [r, c] : users)
        {
            if (c->type.oid != d.base.oid)
            {
                array_users = true;
                continue;
            }
            ddl_effect::validation v;
            v.table = std::make_shared<relation_desc>(*r);
            v.k = not_null ? ddl_effect::validation::kind::domain_not_null : ddl_effect::validation::kind::domain_check;
            v.constraint = c->name;
            if (!not_null)
            {
                // VALUE becomes the column's quoted name.
                std::string col = "\"";
                for (const char ch : c->name)
                    col += ch == '"' ? std::string("\"\"") : std::string(1, ch);
                col += "\"";
                const std::string text = domain_check_text(check_sql);
                const auto word = [](char x) { return std::isalnum(static_cast<unsigned char>(x)) || x == '_'; };
                for (size_t k = 0; k < text.size();)
                {
                    if (text.compare(k, 5, "VALUE") == 0 && (k == 0 || !word(text[k - 1])) &&
                        (k + 5 >= text.size() || !word(text[k + 5])))
                    {
                        v.condition += col;
                        k += 5;
                    }
                    else
                        v.condition += text[k++];
                }
            }
            m_out.validations.push_back(std::move(v));
        }
    };
    switch (s.act)
    {
    case A::set_default: d.default_sql = default_text(*s.value, d.base, *m_cur); break;
    case A::drop_default: d.default_sql.reset(); break;
    case A::set_not_null:
        if (!d.not_null)
        {
            d.not_null = true;
            d.not_null_id = m_env.new_oid();
            d.not_null_name = d.name + "_not_null";
            validate(true, {});
        }
        break;
    case A::drop_not_null:
        d.not_null = false;
        d.not_null_id = 0;
        d.not_null_name.clear();
        break;
    case A::add_constraint:
    {
        if (s.con.t == ast::constraint::type::not_null)
        {
            if (!d.not_null)
            {
                d.not_null = true;
                d.not_null_id = m_env.new_oid();
                d.not_null_name = s.con.name.empty() ? d.name + "_not_null" : s.con.name;
                if (!s.con.not_valid)
                    validate(true, {});
            }
            break;
        }
        if (!domain_check(d, *s.con.e))
            return false;
        domain_desc::check c;
        c.id = m_env.new_oid();
        c.name = s.con.name;
        if (c.name.empty())
        {
            c.name = d.name + "_check";
            for (int k = 1; find_check(c.name) != d.checks.end(); ++k)
                c.name = d.name + "_check" + std::to_string(k);
        }
        else if (find_check(c.name) != d.checks.end() || c.name == d.not_null_name)
            return fail("42710", "constraint \"" + c.name + "\" for domain \"" + d.name + "\" already exists", s.con.loc);
        c.sql = ast::to_sql(*s.con.e);
        c.validated = !s.con.not_valid;
        if (c.validated)
            validate(false, c.sql);
        d.checks.push_back(std::move(c));
        break;
    }
    case A::drop_constraint:
    {
        const auto it = find_check(s.target);
        if (it != d.checks.end())
            d.checks.erase(it);
        else if (d.not_null && s.target == d.not_null_name)
        {
            d.not_null = false;
            d.not_null_id = 0;
            d.not_null_name.clear();
        }
        else if (s.if_exists)
            notice("constraint \"" + s.target + "\" of domain \"" + d.name + "\" does not exist, skipping");
        else
            return fail("42704", "constraint \"" + s.target + "\" of domain \"" + d.name + "\" does not exist", s.loc);
        break;
    }
    case A::rename_constraint:
    {
        const auto it = find_check(s.target);
        if (it == d.checks.end() && !(d.not_null && s.target == d.not_null_name))
            return fail("42704", "constraint \"" + s.target + "\" for domain \"" + d.name + "\" does not exist", s.loc);
        if (find_check(s.new_name) != d.checks.end() || (d.not_null && d.not_null_name == s.new_name))
            return fail("42710", "constraint \"" + s.new_name + "\" for domain \"" + d.name + "\" already exists", s.loc);
        if (it != d.checks.end())
            it->name = s.new_name;
        else
            d.not_null_name = s.new_name;
        break;
    }
    case A::validate_constraint:
    {
        const auto it = find_check(s.target);
        if (it == d.checks.end())
            return fail("42704", "constraint \"" + s.target + "\" of domain \"" + d.name + "\" does not exist", s.loc);
        if (!it->validated)
        {
            validate(false, it->sql);
            it->validated = true;
        }
        break;
    }
    case A::rename:
        if (type_taken(d.schema, s.new_name))
            return fail("42710", "type \"" + s.new_name + "\" already exists", s.loc);
        d.name = s.new_name;
        break;
    case A::owner:
        if (s.owner)
            d.owner = s.owner->name;
        break;
    }
    if (array_users)
        return fail("0A000", "a new constraint of domain \"" + d.name +
                                 "\" is not checked against the arrays of it a table holds; it is refused while one does",
                    s.loc);
    std::vector<catalog_change> ch;
    catalog::put_domain(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::drop_domain(const ast::qname& n, bool if_exists, bool cascade)
{
    const domain_desc* found = domain_named(n);
    if (!found)
    {
        if (if_exists)
        {
            notice("type \"" + n.last() + "\" does not exist, skipping");
            return true;
        }
        return fail("42704", "type \"" + n.last() + "\" does not exist", n.loc);
    }
    if (!must_own(found->owner, "type", found->name))
        return false;
    const domain_desc d = *found;
    // As Postgres reports them: each domain AS d[] followed by what depends on it, then the columns; `order` has the
    // domains to drop, those over another's array first.
    std::vector<std::string> users;
    std::vector<oid> order;
    const std::function<void(const domain_desc&)> walk = [&](const domain_desc& x) {
        for (const domain_desc& y : m_cur->domains())
            if (y.base_domain == x.id && y.id != x.id)
            {
                users.push_back("type " + y.name + " depends on type " + x.name + "[]");
                walk(y);
            }
        for (const auto& [r, c] : domain_columns(x.id))
            users.push_back("column " + c->name + " of " + relation_kind_name(*r) + " " + r->name + " depends on type " +
                            x.name + (c->type.oid != x.base.oid ? "[]" : ""));
        order.push_back(x.id);
    };
    walk(d);
    if (!users.empty() && !cascade)
    {
        std::string detail;
        for (const std::string& u : users)
            detail += (detail.empty() ? "" : "\n") + u;
        return fail("2BP01", "cannot drop type " + d.name + " because other objects depend on it\nDETAIL:  " + detail +
                                 "\nHINT:  Use DROP ... CASCADE to drop the dependent objects too.");
    }
    for (const std::string& u : users)
        notice("drop cascades to " + u.substr(0, u.find(" depends on ")));
    for (const oid id : order)
    {
        std::set<oid> done;
        for (const auto& [r, c0] : domain_columns(id))
        {
            if (!done.insert(r->id).second)
                continue;
            const relation_desc* now = m_cur->relation(r->id);
            if (!now)
                continue;
            if (now->k == relation_desc::kind::composite)
            {
                // A composite type loses the attributes, as ALTER TYPE ... DROP ATTRIBUTE does.
                relation_desc c = *now;
                for (column_desc& col : c.columns)
                    if (!col.dropped && col.domain == id)
                    {
                        col.dropped = true;
                        col.name = "........pg.dropped." + std::to_string(col.attnum) + "........";
                    }
                std::vector<catalog_change> cch;
                catalog::put_relation(c, cch);
                apply(std::move(cch));
                continue;
            }
            // A table loses the columns, as ALTER TABLE ... DROP COLUMN ... CASCADE takes them.
            ast::alter_table_statement a;
            a.loc = n.loc;
            a.name.parts = {schema_of(now->schema), now->name};
            a.name.loc = n.loc;
            for (const column_desc& c : now->columns)
                if (!c.dropped && c.domain == id)
                {
                    ast::alter_table_cmd cmd;
                    cmd.t = ast::alter_table_cmd::type::drop_column;
                    cmd.name = c.name;
                    cmd.cascade = true;
                    a.cmds.push_back(std::move(cmd));
                }
            const std::string tag = m_out.tag;
            if (!alter_table(a))
                return false;
            m_out.tag = tag;
        }
        if (id == d.id)
            break;
        std::vector<catalog_change> ych;
        catalog::drop_domain(id, ych);
        apply(std::move(ych));
    }
    std::vector<catalog_change> ch;
    catalog::drop_domain(d.id, ch);
    apply(std::move(ch));
    return true;
}

std::vector<const relation_desc*> ddl::dependent_views(const std::set<oid>& gone)
{
    // A view depends on what its query names: bound against the catalog without them, it fails.
    std::vector<catalog_change> ch;
    for (const oid id : gone)
        if (const relation_desc* r = m_cur->relation(id))
            catalog::drop_relation(*r, ch);
    const auto after = catalog::with(*m_cur, ch);
    bind_context cx = m_cx, now = m_cx;
    cx.catalog = after.get();
    cx.superuser = now.superuser = true;
    now.catalog = m_cur.get();
    std::vector<const relation_desc*> out;
    for (const auto& v : m_cur->relations())
    {
        if ((v->k != relation_desc::kind::view && v->k != relation_desc::kind::materialized_view) || gone.count(v->id))
            continue;
        std::vector<ast::statement_ptr> stmts;
        ast::parse_error pe;
        if (!ast::parse(v->view_sql, stmts, pe) || stmts.size() != 1)
            continue;
        std::unique_ptr<query> q, q_now;
        bind_error be, be_now;
        // Another session's temporary view does not bind here at all, and depends on nothing this drop takes.
        if (!db::bind(*stmts[0], cx, q, be) && db::bind(*stmts[0], now, q_now, be_now))
            out.push_back(v.get());
    }
    return out;
}

void ddl::rename_in_views(oid rel, int16_t attnum, const std::string& new_name, oid schema)
{
    const relation_desc* target = m_cur->relation(rel);
    if (!target)
        return;
    const std::string old_name = attnum ? std::string() : target->name;
    std::vector<relation_desc> changed;
    for (const auto& v : m_cur->relations())
    {
        if ((v->k != relation_desc::kind::view && v->k != relation_desc::kind::materialized_view) || v->id == rel)
            continue;
        std::vector<ast::statement_ptr> stmts;
        ast::parse_error pe;
        if (!ast::parse(v->view_sql, stmts, pe) || stmts.size() != 1 || stmts[0]->kind != ast::stmt_kind::select)
            continue;
        // The references are found by binding against the catalog as it is, and renamed after.
        std::set<ast::table_ref*> tables;
        std::set<ast::column_ref*> columns;
        bind_context cx = m_cx;
        cx.superuser = true;
        cx.on_relation = [&](const ast::table_ref& t, const relation_desc& r) {
            if (!attnum && r.id == rel)
                tables.insert(const_cast<ast::table_ref*>(&t));
        };
        cx.on_column = [&](const ast::column_ref& c, const relation_desc& r, int16_t a) {
            if (attnum && r.id == rel && a == attnum && !c.fields.empty())
                columns.insert(const_cast<ast::column_ref*>(&c));
        };
        std::unique_ptr<query> q;
        bind_error be;
        if (!db::bind(*stmts[0], cx, q, be) || (tables.empty() && columns.empty()))
            continue;
        for (ast::table_ref* t : tables)
        {
            // Its columns qualified by the old name still mean it: the old name stays as its alias.
            if (!t->alias.present() && new_name != old_name)
                t->alias.name = old_name;
            if (schema)
                t->name.parts = {schema_of(schema), new_name};
            else
                t->name.parts.back() = new_name;
        }
        // A column the view's own output is named by keeps that name, as the view's columns do.
        ast::select_stmt* top = static_cast<ast::select_statement&>(*stmts[0]).select.get();
        while (top && top->t == ast::select_stmt::type::set_op)
            top = top->left.get();
        if (top)
            for (ast::target& t : top->targets)
                if (t.alias.empty() && t.value && t.value->kind == ast::expr_kind::column &&
                    columns.count(static_cast<ast::column_ref*>(t.value.get())))
                    t.alias = static_cast<ast::column_ref&>(*t.value).fields.back();
        for (ast::column_ref* c : columns)
            c->fields.back() = new_name;
        relation_desc copy = *v;
        copy.view_sql = ast::to_sql(*static_cast<ast::select_statement&>(*stmts[0]).select);
        changed.push_back(std::move(copy));
    }
    for (const relation_desc& v : changed)
        put(v);
}

bool ddl::drop_relation(const relation_desc& r, bool cascade, std::set<oid>& gone)
{
    if (gone.count(r.id))
        return true;
    if ((r.k == relation_desc::kind::table || r.k == relation_desc::kind::materialized_view) &&
        !not_in_use(r, r.k == relation_desc::kind::table ? "DROP TABLE" : "DROP MATERIALIZED VIEW"))
        return false;
    if (has_row_type(r) && r.k != relation_desc::kind::composite &&
        !drop_type_users(row_type_of(r), row_array_of(r), relation_kind_name(r) + " " + r.name, r.name, cascade,
                         0))
        return false;
    gone.insert(r.id);
    // A partitioned table's partitions go with it, as their dependency is automatic.
    if (r.k == relation_desc::kind::partitioned)
        for (const relation_desc* p : m_cur->partitions(r.id))
            if (!drop_relation(*p, cascade, gone))
                return false;
    // The foreign keys of other tables that reference this one, every one named when they keep it.
    std::string depends;
    for (const relation_desc* child : m_cur->referencing(r.id))
    {
        if (gone.count(child->id) || m_dropping.count(child->id))
            continue;
        // A clone of a key answers by its key: the one of its table without a parent there.
        const auto own = [&](oid id) -> const constraint_desc* {
            for (const constraint_desc& x : child->constraints)
                if (x.id == id)
                    return &x;
            return nullptr;
        };
        std::set<oid> keys;
        for (const constraint_desc& c : child->constraints)
            if (c.k == constraint_desc::kind::foreign && c.ref_relation == r.id)
            {
                const constraint_desc* key = &c;
                while (key->parent && own(key->parent))
                    key = own(key->parent);
                // A partition's clone of its table's key, or a key of a table dropped with this one, is named there.
                if ((key->parent && !own(key->parent)) || (key != &c && gone.count(key->ref_relation)) ||
                    !keys.insert(key->id).second)
                    continue;
                if (!cascade)
                    depends += (depends.empty() ? "" : "\n") + std::string("constraint ") + key->name + " on table " +
                               child->name + " depends on table " + r.name;
                else
                    notice("drop cascades to constraint " + key->name + " on table " + child->name);
            }
        if (!depends.empty())
            continue;
        relation_desc changed = *child;
        std::erase_if(changed.constraints, [&](const constraint_desc& c) {
            return c.k == constraint_desc::kind::foreign && (c.ref_relation == r.id || keys.count(c.id));
        });
        put(changed);
    }
    if (!depends.empty())
        return fail("2BP01", "cannot drop table " + r.name + " because other objects depend on it\nDETAIL:  " + depends +
                                 "\nHINT:  Use DROP ... CASCADE to drop the dependent objects too.");
    // Views over it.
    for (const relation_desc* v : dependent_views(gone))
    {
        // One a drop before it in this loop took along already.
        if (gone.count(v->id))
            continue;
        if (!cascade)
        {
            gone.erase(r.id);
            return fail("2BP01", "cannot drop " + relation_kind_name(r) + " " + r.name +
                                     " because other objects depend on it\nDETAIL:  " + relation_kind_name(*v) + " " +
                                     shown_name(*v) + " depends on " + relation_kind_name(r) + " " + shown_name(r) +
                                     "\nHINT:  Use DROP ... CASCADE to drop the dependent objects too.");
        }
        notice("drop cascades to " + relation_kind_name(*v) + " " + shown_name(*v));
        if (!drop_relation(*v, true, gone))
            return false;
    }
    // Its owned sequences go with it, as their dependency is automatic.
    for (const auto& s : m_cur->relations())
        if (s->k == relation_desc::kind::sequence && s->sequence && s->sequence->owned_by_relation == r.id &&
            !gone.count(s->id))
        {
            gone.insert(s->id);
            m_out.dropped.push_back(s->tree);
            const oid seq = s->id;
            std::vector<catalog_change> ch;
            catalog::drop_relation(*s, ch);
            apply(std::move(ch));
            drop_acl(seq);
        }
    if (r.k == relation_desc::kind::table || r.k == relation_desc::kind::materialized_view)
    {
        m_out.dropped.push_back(r.tree);
        if (r.rowid_state)
            m_out.dropped.push_back(r.rowid_state);
        for (const index_desc& x : r.indexes)
            if (!x.primary)
                m_out.dropped.push_back(x.tree);
    }
    else if (r.k == relation_desc::kind::sequence)
        m_out.dropped.push_back(r.tree);
    else if (r.k == relation_desc::kind::partitioned)
        for (const index_desc& x : r.indexes)
            if (x.tree)
                m_out.dropped.push_back(x.tree);
    std::vector<catalog_change> ch;
    catalog::drop_relation(r, ch);
    for (const comment_desc* c : m_cur->comments(r.id))
        catalog::put_comment({c->object, c->sub, ""}, ch);
    for (const privilege_desc* p : m_cur->privileges(r.id))
        catalog::drop_privilege(*p, ch);
    apply(std::move(ch));
    unpublish(r.id);
    return true;
}

bool ddl::drop(const ast::drop_statement& s)
{
    const std::string& what = s.object;
    std::string upper = what;
    for (char& c : upper)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    m_out.tag = "DROP " + upper;
    if (what == "function" || what == "procedure")
        return drop_functions(s);
    if (what == "operator")
        return drop_operators(s);
    if (what == "cast")
        return drop_cast(s);
    if (what == "operator class")
        return drop_opclasses(s);
    if (what == "trigger")
        return drop_trigger(s);
    if (what == "policy")
        return drop_policy(s);
    std::set<oid> gone;
    // The tables the statement names all go: a foreign key between two of them needs no CASCADE.
    if (what == "table")
        for (const ast::qname& n : s.names)
        {
            if (const relation_desc* r = lookup(n, true, "table"))
                m_dropping.insert(r->id);
            m_err = {};
        }
    for (const ast::qname& n : s.names)
    {
        if (what == "schema")
        {
            const schema_desc* sc = m_cur->schema(n.last());
            if (!sc)
            {
                if (s.if_exists)
                {
                    notice("schema \"" + n.last() + "\" does not exist, skipping");
                    continue;
                }
                return fail("3F000", "schema \"" + n.last() + "\" does not exist", n.loc);
            }
            if (sc->id == pg_catalog_namespace || sc->name == "information_schema")
                return fail("42501", "cannot drop schema " + sc->name + " because it is required by the database system");
            if (!must_own(sc->owner, "schema", sc->name))
                return false;
            std::vector<const relation_desc*> inside;
            for (const auto& r : m_cur->relations())
                if (r->schema == sc->id)
                    inside.push_back(r.get());
            std::vector<std::string> types;
            for (const enum_desc& e : m_cur->enums())
                if (e.schema == sc->id)
                    types.push_back(e.name);
            // A sequence a table owns goes with the table, and Postgres names only the table.
            std::erase_if(inside, [](const relation_desc* r) {
                return r->k == relation_desc::kind::sequence && r->sequence && r->sequence->owned_by_relation;
            });
            const auto kind_of = [](const relation_desc& r) {
                return r.k == relation_desc::kind::composite ? std::string("type") : relation_kind_name(r);
            };
            if ((!inside.empty() || !types.empty()) && !s.cascade)
                return fail("2BP01", "cannot drop schema " + sc->name + " because other objects depend on it\nDETAIL:  " +
                                         (inside.empty() ? "type " + sc->name + "." + types[0]
                                                         : kind_of(*inside[0]) + " " + inside[0]->name) +
                                         " depends on schema " + sc->name);
            const oid id = sc->id;
            const std::string name = sc->name;
            for (const relation_desc* r : inside)
                if (const relation_desc* still = m_cur->relation(r->id); still && !gone.count(still->id))
                {
                    notice("drop cascades to " + kind_of(*still) + " " + shown_name(*still));
                    const relation_desc copy = *still;
                    if (!drop_relation(copy, true, gone))
                        return false;
                }
            for (const std::string& t : types)
            {
                notice("drop cascades to type " + name + "." + t);
                if (!drop_type(ast::qname{{name, t}, n.loc}, true, true))
                    return false;
            }
            drop_acl(id);
            unpublish(id);
            // A schema's row is deleted by writing it with no row.
            std::vector<catalog_change> ch;
            schema_desc d{id, name, ""};
            catalog::put_schema(d, ch);
            for (auto& c : ch)
                c.row.reset();
            apply(std::move(ch));
            continue;
        }
        if (what == "publication")
        {
            const publication_desc* x = m_cur->publication(n.last());
            if (!x)
            {
                if (s.if_exists)
                {
                    notice("publication \"" + n.last() + "\" does not exist, skipping");
                    continue;
                }
                return fail("42704", "publication \"" + n.last() + "\" does not exist");
            }
            if (!must_own(x->owner, "publication", x->name))
                return false;
            std::vector<catalog_change> ch;
            catalog::drop_publication(x->id, ch);
            apply(std::move(ch));
            continue;
        }
        if (what == "extension")
        {
            const extension_desc* x = m_cur->extension(n.last());
            if (!x && n.last() == "plpgsql")
                return fail("2BP01", "cannot drop extension plpgsql because the sql runtime's procedural language is "
                                     "built in", n.loc);
            if (!x)
            {
                if (s.if_exists)
                {
                    notice("extension \"" + n.last() + "\" does not exist, skipping");
                    continue;
                }
                return fail("42704", "extension \"" + n.last() + "\" does not exist", n.loc);
            }
            if (!must_own(x->owner, "extension", x->name))
                return false;
            // citext's columns, domains and arrays go with it, or hold it.
            if (x->name == "citext" &&
                !drop_type_users(types::citext, types::citext_array, "extension citext", "citext", s.cascade, 0))
                return false;
            if (x->name == "vector")
                for (const auto& [t, arr, nm] : {std::tuple{types::vector, types::vector_array, "vector"},
                                                 std::tuple{types::halfvec, types::halfvec_array, "halfvec"},
                                                 std::tuple{types::sparsevec, types::sparsevec_array, "sparsevec"}})
                    if (!drop_type_users(t, arr, "extension vector", nm, s.cascade, 0))
                        return false;
            std::vector<catalog_change> ch;
            catalog::drop_extension(x->id, ch);
            apply(std::move(ch));
            continue;
        }
        if (what == "index")
        {
            const relation_desc* owner_rel = nullptr;
            const index_desc* x = index_named(n, owner_rel);
            if (!x)
            {
                if (s.if_exists)
                {
                    notice("index \"" + n.last() + "\" does not exist, skipping");
                    continue;
                }
                return fail("42704", "index \"" + n.last() + "\" does not exist", n.loc);
            }
            if (!owner(*owner_rel))
                return false;
            for (const constraint_desc& c : owner_rel->constraints)
                if (c.index == x->id)
                    return fail("2BP01", "cannot drop index " + x->name + " because constraint " + c.name + " on table " +
                                             owner_rel->name + " requires it");
            relation_desc r = *owner_rel;
            m_out.dropped.push_back(x->tree);
            const oid id = x->id;
            std::erase_if(r.indexes, [&](const index_desc& i) { return i.id == id; });
            put(r);
            continue;
        }
        if (what == "type")
        {
            if (!drop_type(n, s.if_exists, s.cascade))
                return false;
            m_out.tag = "DROP TYPE";
            continue;
        }
        if (what == "domain")
        {
            if (!drop_domain(n, s.if_exists, s.cascade))
                return false;
            continue;
        }
        if (what == "collation")
        {
            if (!drop_collation(n, s.if_exists, s.cascade))
                return false;
            continue;
        }
        if (what != "table" && what != "view" && what != "sequence" && what != "materialized view")
            return fail("0A000", "DROP " + upper + " is not supported yet", s.loc);
        const relation_desc* r = lookup(n, true, what.c_str());
        const relation_desc::kind want = what == "table"               ? relation_desc::kind::table
                                         : what == "view"              ? relation_desc::kind::view
                                         : what == "materialized view" ? relation_desc::kind::materialized_view
                                                                       : relation_desc::kind::sequence;
        if (!r)
        {
            if (!m_err.sqlstate.empty())
                return false;
            if (s.if_exists)
            {
                notice(what + " \"" + n.last() + "\" does not exist, skipping");
                continue;
            }
            return fail("42P01", what + " \"" + n.last() + "\" does not exist");   // without a place, as in Postgres
        }
        if (r->k != want && !(want == relation_desc::kind::table && r->k == relation_desc::kind::partitioned))
            return fail("42809", "\"" + r->name + "\" is not a " + what, n.loc);
        if (!owner(*r))
            return false;
        if (want == relation_desc::kind::sequence)
        {
            // A column's default that names it as a regclass depends on it (one through text binds late, as in
            // Postgres); CASCADE drops the default, an owning column's too.
            const std::string call = nextval_text(r->schema, r->name);
            const std::string key = call.substr(8, call.size() - 9);
            const std::string bare = "'" + quote_identifier(r->name) + "'::regclass";
            const std::string qualified =
                "'" + quote_identifier(schema_of(r->schema)) + "." + quote_identifier(r->name) + "'::regclass";
            // nextval('s') as written reads its literal as regclass too; nextval('s'::text) does not.
            const std::vector<std::string> forms{key, bare, qualified, "(" + bare.substr(0, bare.size() - 10) + ")",
                                                 "(" + qualified.substr(0, qualified.size() - 10) + ")"};
            std::vector<relation_desc> changed;
            for (const auto& t : m_cur->relations())
                for (const column_desc& c : t->columns)
                    if (!c.dropped && c.default_sql &&
                        std::any_of(forms.begin(), forms.end(), [&](const std::string& f) {
                            return c.default_sql->find(f) != std::string::npos;
                        }))
                    {
                        const std::string what = "default value for column " + c.name + " of table " + t->name;
                        if (!s.cascade)
                            return fail("2BP01", "cannot drop sequence " + r->name +
                                                     " because other objects depend on it\nDETAIL:  " + what +
                                                     " depends on sequence " + r->name +
                                                     "\nHINT:  Use DROP ... CASCADE to drop the dependent objects too.");
                        notice("drop cascades to " + what);
                        if (changed.empty() || changed.back().id != t->id)
                            changed.push_back(*t);
                        changed.back().columns[static_cast<size_t>(c.attnum - 1)].default_sql.reset();
                    }
            for (const relation_desc& t : changed)
                put(t);
        }
        const relation_desc copy = *r;
        if (!drop_relation(copy, s.cascade, gone))
            return false;
    }
    m_out.view = m_cur;
    return true;
}

bool ddl::function_type(const ast::type_name& t, type_ref& out)
{
    if (t.name.parts.size() == 1 && t.array_dims == 0 && t.mods.empty())
    {
        const std::string& n = t.name.parts[0];
        if (n == "trigger" || n == "void" || n == "record")
        {
            out = {n == "trigger" ? trigger_type_oid : n == "void" ? void_type_oid : types::record, -1};
            return true;
        }
    }
    // A shell type names a type here alone: its I/O functions are made over it before CREATE TYPE fills it.
    m_binder.m_shell_types = true;
    const bool ok = m_binder.type_of_name(t, out);
    m_binder.m_shell_types = false;
    return ok;
}

bool ddl::shell_use(type_oid t, const std::string& lang, bool result, ast::loc_t loc)
{
    const base_type_desc* b = m_cur->base_type(t);
    if (!b || !b->shell() || b->id != t)
        return true;
    if (lang == "sql")
        return fail("42P13", std::string("SQL function cannot ") + (result ? "return" : "accept") + " shell type " + b->name,
                    loc);
    notice(std::string(result ? "return" : "argument") + " type " + b->name + " is only a shell");
    return true;
}

bool ddl::create_function(const ast::create_function_statement& s)
{
    m_out.tag = s.procedure ? "CREATE PROCEDURE" : "CREATE FUNCTION";
    function_desc d;
    std::string name;
    bool temp = false;
    if (!creation_schema(s.name, d.schema, name, temp))
        return false;
    d.name = name;
    d.owner = m_cx.user;
    d.procedure = s.procedure;
    std::string lang;
    for (const char c : s.language)
        lang += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (lang.empty() && !s.sql_body.empty())
        lang = "sql";
    if (lang.empty())
        return fail("42P13", "no language specified", s.loc);
    if ((lang == "lua" || lang == "luau") && !who().superuser)
        return fail("42501", "permission denied for language " + lang, s.loc);
    if (lang != "plpgsql" && lang != "sql" && lang != "lua" && lang != "luau")
    {
        if (lang == "c" || lang == "internal" || lang.starts_with("plpython") || lang.starts_with("plperl") ||
            lang == "pltcl" || lang == "plv8")
            return fail("0A000", "functions in language \"" + lang + "\" are not supported", s.loc);
        return fail("42704", "language \"" + lang + "\" does not exist", s.loc);
    }
    d.language = lang;
    bool outs = false;
    for (const ast::function_arg& a : s.args)
    {
        function_desc::arg x;
        x.name = a.name;
        if (!function_type(a.type, x.type) || !shell_use(x.type.oid, lang, false, a.type.loc))
            return false;
        using M = ast::function_arg::mode;
        x.mode = s.returns_table && a.m == M::out ? 't'
                 : a.m == M::out                  ? 'o'
                 : a.m == M::inout                ? 'b'
                 : a.m == M::variadic             ? 'v'
                                                  : 'i';
        outs |= x.mode == 'o' || x.mode == 'b';
        if (a.default_)
            x.default_sql = ast::to_sql(*a.default_);
        if (x.type.oid == trigger_type_oid)
            return fail("42P13", lang == "sql" ? "SQL functions cannot have arguments of type trigger"
                                               : "PL/pgSQL functions cannot accept type trigger", a.type.loc);
        d.args.push_back(std::move(x));
    }
    if (s.returns)
    {
        if (!function_type(*s.returns, d.result) || !shell_use(d.result.oid, lang, true, s.returns->loc))
            return false;
        d.returns_set = s.returns->setof;
    }
    else if (s.returns_table)
    {
        // One column is the result type itself, as prorettype has it; more are a record.
        size_t n = 0;
        for (const function_desc::arg& a : d.args)
            if (a.mode == 't')
                ++n, d.result = a.type;
        if (n != 1)
            d.result = {types::record, -1};
        d.returns_set = true;
    }
    else if (s.procedure)
        d.result = {void_type_oid, -1};
    else if (outs)
    {
        size_t n = 0;
        for (const function_desc::arg& a : d.args)
            if (a.mode == 'o' || a.mode == 'b')
            {
                ++n;
                d.result = a.type;
            }
        if (n > 1)
            d.result = {types::record, -1};
    }
    else
        return fail("42P13", "function result type must be specified", s.loc);
    if (d.result.oid == trigger_type_oid)
    {
        if (!d.signature().empty())
            return fail("42P13", "trigger functions cannot have declared arguments\nHINT:  The arguments of the trigger "
                                 "can be accessed through TG_NARGS and TG_ARGV instead.", s.loc);
        if (lang == "sql")
            return fail("42P13", "SQL functions cannot return type trigger", s.loc);
    }
    if (s.body)
        d.body = *s.body;
    else if (!s.sql_body.empty())
        d.body = s.sql_body;
    else
        return fail("42P13", "no function body specified", s.loc);
    if (lang == "lua" || lang == "luau")
    {
        // What a Lua function takes and gives here: values of concrete types, one at a time.
        if (!s.body)
            return fail("42P13", "no function body specified", s.loc);
        // The any and anycompatible families, each bound per call; the other pseudo-types refused.
        // cstring and the types CREATE TYPE makes (shells among them) are what a base type's I/O functions take.
        const auto poly = [&](type_oid t) {
            return polymorphic_any(t) || polymorphic_compatible(t) || t == types::cstring || m_cur->base_type(t);
        };
        bool takes_any = false, takes_compatible = false;
        for (const function_desc::arg& a : d.args)
        {
            if (type_of(a.type.oid) && type_of(a.type.oid)->cat == category::pseudo && !poly(a.type.oid))
                return fail("0A000", "a LANGUAGE lua function takes no argument of type " +
                                         std::string(type_of(a.type.oid)->name), s.loc);
            if (a.mode == 'i' || a.mode == 'b' || a.mode == 'v')
                takes_any |= polymorphic_any(a.type.oid), takes_compatible |= polymorphic_compatible(a.type.oid);
        }
        if (type_of(d.result.oid) && type_of(d.result.oid)->cat == category::pseudo && d.result.oid != void_type_oid &&
            d.result.oid != types::record && d.result.oid != trigger_type_oid && !poly(d.result.oid))
            return fail("0A000", "a LANGUAGE lua function cannot return type " + std::string(type_of(d.result.oid)->name),
                        s.loc);
        for (const function_desc::arg& a : d.args)
            if ((a.mode == 'o' || a.mode == 'b' || a.mode == 't') &&
                ((polymorphic_any(a.type.oid) && !takes_any) || (polymorphic_compatible(a.type.oid) && !takes_compatible)))
                return fail("42P13", "cannot determine result data type", s.loc);
        if ((polymorphic_any(d.result.oid) && !takes_any) || (polymorphic_compatible(d.result.oid) && !takes_compatible))
        {
            const std::string t(type_of(d.result.oid)->name);
            return fail("42P13", "cannot determine result data type\nDETAIL:  A result of type " + t +
                                     (polymorphic_any(d.result.oid)
                                          ? " requires at least one input of type anyelement, anyarray, anynonarray, "
                                            "anyenum, anyrange, or anymultirange."
                                          : " requires at least one input of type anycompatible, anycompatiblearray, "
                                            "anycompatiblenonarray, or anycompatiblerange."), s.loc);
        }
        db_error e;
        if (m_cx.routines && !m_cx.routines->check(d, e))
            return fail(e.sqlstate, e.message, s.loc);
    }
    else if (lang == "plpgsql")
    {
        if (!s.body)
            return fail("42P13", "no function body specified", s.loc);
        pl_block blk;
        db_error e;
        if (!parse_plpgsql(d.body, blk, e))
            return fail(e.sqlstate, e.message + (e.hint.empty() ? std::string() : "\nHINT:  " + e.hint), s.loc);
        // A function returning void returns no value, as plpgsql's compiler checks it.
        const auto valued = [](const auto& self, const std::vector<pl_stmt>& steps) -> bool {
            for (const pl_stmt& st : steps)
            {
                if (st.k == pl_stmt::kind::return_ &&
                    st.text.find_first_not_of(" \t\r\n") != std::string::npos)
                    return true;
                for (const auto& [c, b] : st.branches)
                    if (self(self, b))
                        return true;
                if (self(self, st.otherwise) || self(self, st.body))
                    return true;
            }
            return false;
        };
        if (!d.procedure && d.result.oid == void_type_oid && valued(valued, blk.body))
            return fail("42804", "RETURN cannot have a parameter in function returning void", s.loc);
    }
    else
    {
        std::vector<ast::statement_ptr> stmts;
        ast::parse_error pe;
        const std::string text = s.body ? d.body : "SELECT " + d.body.substr(d.body.find_first_of(" \t\n") + 1);
        if (!ast::parse(text, stmts, pe))
            return fail(pe.sqlstate.empty() ? "42601" : pe.sqlstate, pe.message, s.loc);
    }
    d.volatility = s.volatility ? s.volatility : 'v';
    d.strict = s.strict > 0;
    d.security_definer = s.security_definer > 0;
    d.leakproof = s.leakproof > 0;
    d.parallel = s.parallel.empty() ? 'u' : s.parallel[0];
    d.cost = s.cost.value_or(100);
    d.rows = d.returns_set ? s.rows.value_or(1000) : 0;
    for (const auto& [n, v] : s.set)
    {
        std::string val = v;
        if (val.size() >= 2 && val.front() == '\'' && val.back() == '\'')
            val = val.substr(1, val.size() - 2);
        d.config.push_back(n + "=" + val);
    }
    // The function of the same name and argument types is replaced, or the name is refused.
    const std::vector<type_oid> sig = d.signature();
    const function_desc* old = nullptr;
    for (const function_desc& f : m_cur->functions())
        if (f.schema == d.schema && f.name == d.name && f.signature() == sig)
            old = &f;
    if (old)
    {
        if (!s.or_replace)
            return fail("42723", "function \"" + name + "\" already exists with same argument types", s.loc);
        if (!must_own(old->owner, "function", name))
            return false;
        if (old->procedure != d.procedure)
            return fail("42809", std::string("cannot change routine kind\nDETAIL:  \"") + name + "\" is a " +
                                     (old->procedure ? "procedure." : "function."), s.loc);
        if (old->result != d.result || old->returns_set != d.returns_set)
            return fail("42P13", "cannot change return type of existing function\nHINT:  Use DROP FUNCTION " +
                                     function_signature(*m_cur, *old, m_cx.search_path) + " first.", s.loc);
        d.id = old->id;
        d.owner = old->owner;
    }
    else
        d.id = m_env.new_oid();
    std::vector<catalog_change> ch;
    catalog::put_function(d, ch);
    apply(std::move(ch));
    return true;
}

bool ddl::create_trigger(const ast::create_trigger_statement& s)
{
    m_out.tag = "CREATE TRIGGER";
    const relation_desc* t = lookup(s.table, false, "relation");
    if (!t)
        return false;
    using T = ast::create_trigger_statement::timing;
    const bool view = t->k == relation_desc::kind::view;
    if (t->k != relation_desc::kind::table && !view)
        return fail("42809", "\"" + t->name + "\" is not a table or view", s.table.loc);
    if (view && s.when_ != T::instead_of && s.row)
        return fail("42809", "\"" + t->name + "\" is a view\nDETAIL:  Views cannot have row-level BEFORE or AFTER triggers.",
                    s.table.loc);
    if (view && s.when_ != T::instead_of && (s.events & trigger_truncate))
        return fail("42809", "\"" + t->name + "\" is a view\nDETAIL:  Views cannot have TRUNCATE triggers.", s.table.loc);
    if (!view && s.when_ == T::instead_of)
        return fail("42809", "\"" + t->name + "\" is a table\nDETAIL:  Tables cannot have INSTEAD OF triggers.",
                    s.table.loc);
    if (s.when_ == T::instead_of)
    {
        if (!s.row)
            return fail("0A000", "INSTEAD OF triggers must be FOR EACH ROW", s.loc);
        if (s.when)
            return fail("0A000", "INSTEAD OF triggers cannot have WHEN conditions", s.when_loc);
        if (!s.update_columns.empty())
            return fail("0A000", "INSTEAD OF triggers cannot have column lists", s.loc);
    }
    if (s.row && (s.events & trigger_truncate))
        return fail("0A000", "TRUNCATE FOR EACH ROW triggers are not supported", s.loc);
    if (!s.referencing.empty())
        return fail("0A000", "transition tables (REFERENCING) are not supported", s.loc);
    if (s.constraint && (s.when_ != T::after || !s.row))
        return fail("42601", "constraint triggers must be AFTER ROW", s.loc);
    if (s.constraint && s.initially_deferred)
        return fail("0A000", "deferred constraint triggers are not supported: they fire at the statement's end", s.loc);
    if (view)
        return fail("0A000", "triggers on views are not supported yet", s.table.loc);
    if (!must_own(t->owner, "table", t->name))
        return false;
    int matches = 0;
    const std::vector<type_oid> none;
    const function_desc* f = find_function(*m_cur, m_cx.search_path, s.function.parts, &none, matches);
    if (!f)
        return fail("42883", "function " + s.function.last() + "() does not exist", s.function.loc);
    if (f->result.oid != trigger_type_oid)
        return fail("42P17", "function " + f->name + " must return type trigger", s.function.loc);
    trigger_desc d;
    d.name = s.name.substr(0, std::min(s.name.size(), name_max));
    d.function = f->id;
    d.type = static_cast<uint16_t>((s.row ? trigger_row : 0) | (s.when_ == T::before ? trigger_before : 0) |
                                   (s.when_ == T::instead_of ? trigger_instead : 0) | s.events);
    for (const std::string& col : s.update_columns)
    {
        const column_desc* c = t->column(col);
        if (!c)
            return fail("42703", "column \"" + col + "\" of relation \"" + t->name + "\" does not exist", s.loc);
        if (std::find(d.columns.begin(), d.columns.end(), c->attnum) != d.columns.end())
            return fail("42701", "column \"" + col + "\" specified more than once", s.loc);
        d.columns.push_back(c->attnum);
    }
    d.args = s.args;
    if (s.when)
    {
        const std::string sql = ast::to_sql(*s.when);
        const bool ins = s.events & trigger_insert, del = s.events & trigger_delete;
        const auto binds = [&](bool with_new, bool with_old, bind_error& be) {
            pl_frame fr = trigger_frame(*t, row_type_of(*t), with_new, with_old, false);
            bind_context cx = m_cx;
            cx.frame = &fr;
            bound::expr_ptr e;
            return bind_expression(sql, nullptr, cx, type_ref{types::bool_, -1}, e, be);
        };
        bind_error be;
        if (!binds(s.row, s.row, be))
        {
            if (!s.row)
                return fail("42P17", "statement trigger's WHEN condition cannot reference column values", s.when_loc);
            return fail(be.sqlstate, be.message, s.when_loc);
        }
        if (ins && !binds(true, false, be))
            return fail("42P17", "INSERT trigger's WHEN condition cannot reference OLD values", s.when_loc);
        if (del && !binds(false, true, be))
            return fail("42P17", "DELETE trigger's WHEN condition cannot reference NEW values", s.when_loc);
        d.when_sql = sql;
    }
    // A BEFORE ROW body runs inside the change, as expressions: a statement there is refused now.
    if (s.when_ == T::before && s.row && f->language == "plpgsql")
    {
        pl_block blk;
        db_error e;
        if (parse_plpgsql(f->body, blk, e))
            if (const std::string why = before_row_refusal(blk); !why.empty())
                return fail("0A000", why, s.loc);
    }
    relation_desc r = *t;
    bool replaced = false;
    for (trigger_desc& x : r.triggers)
        if (x.name == d.name)
        {
            if (!s.or_replace)
                return fail("42710", "trigger \"" + d.name + "\" for relation \"" + t->name + "\" already exists", s.loc);
            d.id = x.id;
            d.enabled = x.enabled;
            x = d;
            replaced = true;
        }
    if (!replaced)
    {
        d.id = m_env.new_oid();
        r.triggers.push_back(std::move(d));
        std::sort(r.triggers.begin(), r.triggers.end(),
                  [](const trigger_desc& a, const trigger_desc& b) { return a.name < b.name; });
    }
    put(r);
    return true;
}

bool ddl::bind_policy(const relation_desc& t, const std::string& sql, bind_error& be, int16_t attnum,
                      std::vector<ast::column_ref*>* refs, std::vector<ast::statement_ptr>* tree)
{
    std::vector<ast::statement_ptr> own;
    std::vector<ast::statement_ptr>& stmts = tree ? *tree : own;
    ast::parse_error pe;
    const std::string text = "SELECT FROM " + quote_identifier(schema_of(t.schema)) + "." + quote_identifier(t.name) +
                             " WHERE " + sql;
    if (!ast::parse(text, stmts, pe) || stmts.size() != 1)
    {
        be = {"42601", "the policy's expression does not read: " + pe.message, {}, {}, 0};
        return false;
    }
    bind_context cx = m_cx;
    cx.catalog = m_cur.get();
    cx.superuser = true;
    cx.who = {};
    cx.on_column = [&](const ast::column_ref& c, const relation_desc& r, int16_t a) {
        if (refs && r.id == t.id && a == attnum && !c.fields.empty())
            refs->push_back(const_cast<ast::column_ref*>(&c));
    };
    std::unique_ptr<query> q;
    if (db::bind(*stmts[0], cx, q, be))
        return true;
    // The binder speaks of WHERE; Postgres of the policy.
    for (std::string* m : {&be.message})
    {
        if (const size_t at = m->find("argument of WHERE"); at != std::string::npos)
            m->replace(at, 17, "argument of POLICY");
        if (const size_t at = m->find("not allowed in WHERE"); at != std::string::npos)
            m->replace(at, 20, "not allowed in policy expressions");
    }
    return false;
}

bool ddl::policies_on_column(relation_desc& r, int16_t attnum, const std::string* to, std::string& uses)
{
    for (policy_desc& p : r.policies)
        for (std::optional<std::string>* sql : {&p.using_sql, &p.check_sql})
        {
            if (!*sql)
                continue;
            std::vector<ast::column_ref*> refs;
            std::vector<ast::statement_ptr> tree;
            bind_error be;
            if (!bind_policy(r, **sql, be, attnum, &refs, &tree) || refs.empty())
                continue;
            if (!to)
            {
                uses = p.name;
                return true;
            }
            for (ast::column_ref* c : refs)
                c->fields.back() = *to;
            const auto& sel = static_cast<const ast::select_statement&>(*tree[0]).select;
            if (sel && sel->where)
                *sql = ast::to_sql(*sel->where);
        }
    return true;
}

bool ddl::policy(const ast::policy_statement& s)
{
    m_out.tag = s.create ? "CREATE POLICY" : "ALTER POLICY";
    const relation_desc* t = lookup(s.table, false, "relation");
    if (!t)
        return false;
    if (t->k != relation_desc::kind::table && t->k != relation_desc::kind::partitioned)
        return fail("42809", "\"" + t->name + "\" is not a table", s.table.loc);
    if (!must_own(t->owner, "table", t->name))
        return false;
    relation_desc r = *t;
    const std::string name = s.name.substr(0, std::min(s.name.size(), name_max));
    auto it = std::find_if(r.policies.begin(), r.policies.end(), [&](const policy_desc& p) { return p.name == name; });
    if (s.create && it != r.policies.end())
        return fail("42710", "policy \"" + name + "\" for table \"" + t->name + "\" already exists");
    if (!s.create && it == r.policies.end())
        return fail("42704", "policy \"" + name + "\" for table \"" + t->name + "\" does not exist");
    if (!s.new_name.empty())
    {
        if (std::any_of(r.policies.begin(), r.policies.end(), [&](const policy_desc& p) { return p.name == s.new_name; }))
            return fail("42710", "policy \"" + s.new_name + "\" for table \"" + t->name + "\" already exists");
        it->name = s.new_name;
        std::sort(r.policies.begin(), r.policies.end(),
                  [](const policy_desc& a, const policy_desc& b) { return a.name < b.name; });
        put(r);
        return true;
    }
    policy_desc d = s.create ? policy_desc{} : *it;
    if (s.create)
    {
        d.name = name;
        d.command = s.command;
        d.permissive = !s.restrictive;
    }
    if (s.roles)
    {
        d.roles.clear();
        bool pub = false;
        for (const ast::role_spec& spec : *s.roles)
        {
            std::string n;
            if (!role_name(spec, n, true))
                return false;
            if (n.empty())
                pub = true;
            else if (std::find(d.roles.begin(), d.roles.end(), n) == d.roles.end())
                d.roles.push_back(n);
        }
        // PUBLIC beside other roles is PUBLIC alone, as Postgres warns and keeps it.
        if (pub)
        {
            if (!d.roles.empty())
                notice("ignoring specified roles other than PUBLIC");
            d.roles.clear();
        }
    }
    if (s.using_ && d.command == 'a')
        return fail("42601", "only WITH CHECK expression allowed for INSERT");
    if (s.check && (d.command == 'r' || d.command == 'd'))
        return fail("42601", "WITH CHECK cannot be applied to SELECT or DELETE");
    for (const auto& [e, slot, loc] : {std::tuple{s.using_.get(), &d.using_sql, s.using_loc},
                                       std::tuple{s.check.get(), &d.check_sql, s.check_loc}})
    {
        if (!e)
            continue;
        const std::string sql = ast::to_sql(*e);
        bind_error be;
        if (!bind_policy(r, sql, be))
            return fail(be.sqlstate, be.message, loc);
        *slot = sql;
    }
    if (s.create)
    {
        d.id = m_env.new_oid();
        r.policies.push_back(std::move(d));
    }
    else
        *it = std::move(d);
    std::sort(r.policies.begin(), r.policies.end(),
              [](const policy_desc& a, const policy_desc& b) { return a.name < b.name; });
    put(r);
    return true;
}

bool ddl::drop_policy(const ast::drop_statement& s)
{
    const std::string n = s.names.empty() ? std::string() : s.names[0].last();
    const relation_desc* t = lookup(s.on, true, "relation");
    if (!m_err.sqlstate.empty())
        return false;
    if (!t)
    {
        if (s.if_exists)
        {
            notice("relation \"" + s.on.last() + "\" does not exist, skipping");
            return true;
        }
        return fail("42P01", "relation \"" + s.on.last() + "\" does not exist", s.on.loc);
    }
    const auto it = std::find_if(t->policies.begin(), t->policies.end(), [&](const policy_desc& p) { return p.name == n; });
    if (it == t->policies.end())
    {
        if (s.if_exists)
        {
            notice("policy \"" + n + "\" for relation \"" + t->name + "\" does not exist, skipping");
            return true;
        }
        return fail("42704", "policy \"" + n + "\" for table \"" + t->name + "\" does not exist");
    }
    if (!must_own(t->owner, "table", t->name))
        return false;
    relation_desc r = *t;
    std::erase_if(r.policies, [&](const policy_desc& p) { return p.name == n; });
    put(r);
    return true;
}

bool ddl::drop_trigger(const ast::drop_statement& s)
{
    const std::string n = s.names.empty() ? std::string() : s.names[0].last();
    const relation_desc* t = lookup(s.on, true, "relation");
    if (!m_err.sqlstate.empty())
        return false;
    if (!t)
    {
        if (s.if_exists)
        {
            notice("relation \"" + s.on.last() + "\" does not exist, skipping");
            return true;
        }
        return fail("42P01", "relation \"" + s.on.last() + "\" does not exist", s.on.loc);
    }
    relation_desc r = *t;
    const auto it = std::find_if(r.triggers.begin(), r.triggers.end(), [&](const trigger_desc& x) { return x.name == n; });
    if (it == r.triggers.end())
    {
        if (s.if_exists)
        {
            notice("trigger \"" + n + "\" for relation \"" + t->name + "\" does not exist, skipping");
            return true;
        }
        return fail("42704", "trigger \"" + n + "\" for table \"" + t->name + "\" does not exist", s.loc);
    }
    if (!must_own(t->owner, "relation", t->name))
        return false;
    r.triggers.erase(it);
    put(r);
    return true;
}

bool ddl::drop_functions(const ast::drop_statement& s)
{
    for (size_t i = 0; i < s.names.size(); ++i)
    {
        const ast::qname& n = s.names[i];
        const function_desc* f = nullptr;
        std::string shown;
        const auto* sig = i < s.signatures.size() && s.signatures[i] ? &*s.signatures[i] : nullptr;
        if (!function_named(n, sig, s.if_exists, f, shown))
            return false;
        if (!f)
        {
            notice("function " + shown + " does not exist, skipping");
            continue;
        }
        if (!must_own(f->owner, "function", n.last()))
            return false;
        const oid id = f->id;
        const std::string text = function_signature(*m_cur, *f, m_cx.search_path);
        std::vector<std::pair<oid, std::string>> users;
        std::string detail;
        for (const auto& r : m_cur->relations())
            for (const trigger_desc& t : r->triggers)
                if (t.function == id)
                {
                    users.emplace_back(r->id, t.name);
                    detail += (detail.empty() ? "" : "\n") + std::string("trigger ") + t.name + " on table " + r->name +
                              " depends on function " + text;
                }
        for (const operator_desc& o : m_cur->operators())
            if (o.function == id)
                detail += (detail.empty() ? "" : "\n") + operator_text(o) + " depends on function " + text;
        for (const cast_desc& c : m_cur->casts())
            if (c.function == id)
                detail += (detail.empty() ? "" : "\n") + cast_text(c.source, c.target) + " depends on function " + text;
        for (const opclass_desc& c : m_cur->opclasses())
            for (const auto& [k, fn] : c.functions)
                if (fn == id)
                    detail += (detail.empty() ? "" : "\n") + std::string("operator class ") + c.name + " for access method " +
                              c.method + " depends on function " + text;
        // A range's CANONICAL or SUBTYPE_DIFF: the type goes first (DROP TYPE ... CASCADE takes the function along).
        for (const range_desc& r : m_cur->ranges())
            if (r.canonical == id || r.subtype_diff == id)
            {
                if (s.cascade)
                    return fail("2BP01", "cannot drop function " + text + " because type " + r.name +
                                             " depends on it\nHINT:  Drop the type first: DROP TYPE " + r.name + " CASCADE.");
                detail += (detail.empty() ? "" : "\n") + std::string("type ") + r.name + " depends on function " + text;
            }
        std::vector<oid> types_of;
        for (const base_type_desc& b : m_cur->base_types())
            if (b.input == id || b.output == id || b.receive == id || b.send == id)
            {
                types_of.push_back(b.id);
                detail += (detail.empty() ? "" : "\n") + std::string("type ") + b.name + " depends on function " + text;
                // And what depends on the type, in the order it was made, but the function itself.
                std::vector<oid> made;
                auto over = type_users(b.id, b.array_id, b.name, &made);
                std::vector<size_t> order(over.size());
                std::iota(order.begin(), order.end(), size_t{0});
                std::stable_sort(order.begin(), order.end(), [&](size_t x, size_t y) { return made[x] < made[y]; });
                for (const size_t k : order)
                    if (!(made[k] == id && over[k].second.starts_with("function ")))
                        detail += "\n" + over[k].second;
            }
        if (!detail.empty() && !s.cascade)
            return fail("2BP01", "cannot drop function " + text + " because other objects depend on it\nDETAIL:  " +
                                     detail + "\nHINT:  Use DROP ... CASCADE to drop the dependent objects too.");
        if (!drop_operator_users(id, 0, 0))
            return false;
        // A base type made over the function goes, and with it what is over the type (the function among them).
        for (const oid t : types_of)
            if (const base_type_desc* b = m_cur->base_type(t); b && b->id == t)
            {
                notice("drop cascades to type " + b->name);
                if (!drop_base(*b, true))
                    return false;
            }
        if (!m_cur->function(id))
            continue;
        for (const auto& [rel, trig] : users)
        {
            const relation_desc* r = m_cur->relation(rel);
            if (!r)
                continue;
            relation_desc copy = *r;
            notice("drop cascades to trigger " + trig + " on table " + r->name);
            std::erase_if(copy.triggers, [&](const trigger_desc& x) { return x.name == trig; });
            put(copy);
        }
        std::vector<catalog_change> ch;
        catalog::drop_function(id, ch);
        apply(std::move(ch));
    }
    return true;
}

std::string ddl::operator_text(const operator_desc& o) const
{
    const auto t = [&](type_oid x) { return x ? format_type(*m_cur, x, -1, m_cx.search_path) : std::string("NONE"); };
    const bool visible = o.schema == pg_catalog_namespace ||
                         std::find_if(m_cx.search_path.begin(), m_cx.search_path.end(), [&](const std::string& p) {
                             return p == schema_of(o.schema);
                         }) != m_cx.search_path.end();
    return "operator " + (visible ? std::string() : schema_of(o.schema) + ".") + o.name + "(" + t(o.left) + "," +
           t(o.right) + ")";
}

std::string ddl::cast_text(type_oid source, type_oid target) const
{
    return "cast from " + format_type(*m_cur, source, -1, m_cx.search_path) + " to " +
           format_type(*m_cur, target, -1, m_cx.search_path);
}

std::string ddl::type_owner(type_oid t) const
{
    if (const enum_desc* e = m_cur->enum_type(t))
        return e->owner;
    if (const domain_desc* d = m_cur->domain(t))
        return d->owner;
    if (const range_desc* r = m_cur->range_type(t))
        return r->owner;
    if (const relation_desc* r = m_cur->by_row_type(t))
        return r->owner;
    return std::string(bootstrap_role);
}

bool ddl::operator_type(const ast::type_name& t, type_oid& out)
{
    type_ref r;
    if (!function_type(t, r))
        return false;
    if (r.oid == trigger_type_oid || r.oid == void_type_oid)
        return fail("42P13", "operator argument types cannot be " + format_type(r.oid, -1), t.loc);
    out = r.oid;
    return true;
}

const operator_desc* ddl::operator_named(const ast::qname& n, type_oid left, type_oid right) const
{
    if (n.parts.size() >= 2)
    {
        const schema_desc* sd = find_schema(m_cx, n.parts[n.parts.size() - 2]);
        return sd ? m_cur->operator_(sd->id, n.last(), left, right) : nullptr;
    }
    for (const std::string& p : m_cx.search_path)
        if (const schema_desc* sd = find_schema(m_cx, p))
            if (const operator_desc* o = m_cur->operator_(sd->id, n.last(), left, right))
                return o;
    return nullptr;
}

bool ddl::drop_operator_users(oid function, oid type, oid array, bool tell)
{
    const auto of = [&](type_oid t) { return type && t && (t == type || t == array); };
    std::vector<oid> ops, casts;
    for (const operator_desc& o : m_cur->operators())
        if ((function && o.function == function) || of(o.left) || of(o.right) || of(o.result))
            ops.push_back(o.id);
    for (const cast_desc& c : m_cur->casts())
        if ((function && c.function == function) || of(c.source) || of(c.target))
            casts.push_back(c.id);
    std::vector<catalog_change> ch;
    // An operator class over the type, or holding the function or one of the operators that go, goes with them.
    for (const opclass_desc& c : m_cur->opclasses())
    {
        bool uses = of(c.type);
        for (const auto& [k, f] : c.functions)
            uses |= function && f == function;
        for (const auto& [k, o] : c.operators)
            uses |= std::find(ops.begin(), ops.end(), o) != ops.end();
        if (!uses)
            continue;
        if (function && tell)
            notice("drop cascades to operator class " + c.name + " for access method " + c.method);
        catalog::drop_opclass(c.id, ch);
    }
    for (const oid id : ops)
    {
        // The operators naming it as their commutator or negator lose the link, as RemoveOperatorById does.
        for (const operator_desc& o : m_cur->operators())
            if (o.id != id && (o.commutator == id || o.negator == id) &&
                std::find(ops.begin(), ops.end(), o.id) == ops.end())
            {
                operator_desc k = o;
                k.commutator = k.commutator == id ? 0 : k.commutator;
                k.negator = k.negator == id ? 0 : k.negator;
                catalog::put_operator(k, ch);
            }
        if (function && tell)
            notice("drop cascades to " + operator_text(*m_cur->operator_(id)));
        catalog::drop_operator(id, ch);
    }
    for (const oid id : casts)
    {
        if (function && tell)
            for (const cast_desc& c : m_cur->casts())
                if (c.id == id)
                    notice("drop cascades to " + cast_text(c.source, c.target));
        catalog::drop_cast(id, ch);
    }
    if (!ch.empty())
        apply(std::move(ch));
    return true;
}

bool ddl::create_operator(const ast::create_operator_statement& s)
{
    m_out.tag = "CREATE OPERATOR";
    for (const std::string& u : s.unknown)
        notice("WARNING:  operator attribute \"" + u + "\" not recognized");
    operator_desc d;
    d.owner = m_cx.user;
    bool temp = false;
    ast::qname n = s.name;
    std::string name;
    if (!creation_schema(n, d.schema, name, temp))
        return false;
    d.name = s.name.last();
    if (d.name.size() >= name_max)
        return fail("42601", "operator name too long", s.loc);
    if (s.function.parts.empty())
        return fail("42P13", "operator function must be specified");
    if (!s.left && !s.right)
        return fail("42P13", "operator argument types must be specified", s.loc);
    if (!s.right)
        return fail("42P13", "operator right argument type must be specified\nDETAIL:  Postfix operators are not "
                             "supported.", s.loc);
    if ((s.left && !operator_type(*s.left, d.left)) || !operator_type(*s.right, d.right))
        return false;
    // The function, of the operator's argument types: one CREATE FUNCTION made, else a built-in one.
    std::vector<type_oid> sig;
    if (d.left)
        sig.push_back(d.left);
    sig.push_back(d.right);
    int matches = 0;
    const function_desc* f = find_function(*m_cur, m_cx.search_path, s.function.parts, &sig, matches);
    if (f)
    {
        if (f->procedure)
            return fail("42809", f->name + " is a procedure", s.loc);
        if (f->returns_set)
            return fail("42P13", "operator function cannot return a set", s.loc);
        d.function = f->id;
        d.result = f->result.oid;
    }
    else
    {
        resolved r;
        db_error ignored;
        if (s.function.parts.size() <= 1 || s.function.parts[0] == "pg_catalog")
            if (resolve_function(s.function.last(), sig, r, ignored) && r.func && r.func->args == sig && r.func->oid &&
                !r.func->set_returning && !r.func->agg)
            {
                d.function = r.func->oid;
                d.result = r.func->result;
            }
        if (!d.function)
        {
            std::string shown;
            for (const type_oid t : sig)
                shown += (shown.empty() ? "" : ", ") + format_type(*m_cur, t, -1, m_cx.search_path);
            return fail("42883", "function " + s.function.last() + "(" + shown + ") does not exist", s.loc);
        }
    }
    if (d.result != types::bool_)
    {
        if (s.negator.parts.size())
            return fail("42P13", "only boolean operators can have negators", s.loc);
        if (s.restrict_.parts.size())
            return fail("42P13", "only boolean operators can have restriction selectivity", s.loc);
        if (s.join.parts.size())
            return fail("42P13", "only boolean operators can have join selectivity", s.loc);
        if (s.merges)
            return fail("42P13", "only boolean operators can merge join", s.loc);
        if (s.hashes)
            return fail("42P13", "only boolean operators can hash", s.loc);
    }
    if (!d.left && (s.commutator.parts.size() || s.merges || s.hashes || s.join.parts.size()))
        return fail("42P13", s.commutator.parts.size() ? "operator without left argument cannot have commutator"
                             : s.join.parts.size()    ? "only binary operators can have join selectivity"
                             : s.merges               ? "only binary operators can merge join"
                                                      : "only binary operators can hash", s.loc);
    d.restrict_ = s.restrict_.parts.empty() ? std::string() : s.restrict_.last();
    d.join = s.join.parts.empty() ? std::string() : s.join.last();
    d.hashes = s.hashes;
    d.merges = s.merges;
    const operator_desc* old = m_cur->operator_(d.schema, d.name, d.left, d.right);
    if (old && old->function)
        return fail("42723", "operator " + d.name + " already exists", s.loc);
    if (!old && d.schema == pg_catalog_namespace)
        return fail("42501", "permission denied for schema pg_catalog", s.loc);
    if (old && !must_own(old->owner, "operator", d.name))
        return false;
    d.id = old ? old->id : m_env.new_oid();
    std::vector<catalog_change> ch;
    // A COMMUTATOR (right, left) or a NEGATOR (left, right) not made yet is made as a shell, linked back to this one.
    const auto link = [&](const ast::qname& other, bool commutator, oid& out) -> bool {
        if (other.parts.empty())
            return true;
        const type_oid l = commutator ? d.right : d.left, r = commutator ? d.left : d.right;
        oid sc = d.schema;
        if (other.parts.size() >= 2)
        {
            const schema_desc* sd = find_schema(m_cx, other.parts[other.parts.size() - 2]);
            if (!sd)
                return fail("3F000", "schema \"" + other.parts[other.parts.size() - 2] + "\" does not exist", s.loc);
            sc = sd->id;
        }
        if (sc == d.schema && other.last() == d.name && l == d.left && r == d.right)
        {
            if (!commutator)
                return fail("42P13", "operator cannot be its own negator", s.loc);
            out = d.id;
            return true;
        }
        if (const operator_desc* o = m_cur->operator_(sc, other.last(), l, r))
        {
            out = o->id;
            const oid back = commutator ? o->commutator : o->negator;
            if (back && back != d.id)
                return fail("42P13", std::string(commutator ? "commutator" : "negator") + " operator " + o->name +
                                         " is already the " + (commutator ? "commutator" : "negator") +
                                         " of operator " + operator_text(*m_cur->operator_(back)).substr(9), s.loc);
            operator_desc k = *o;
            (commutator ? k.commutator : k.negator) = d.id;
            catalog::put_operator(k, ch);
            return true;
        }
        operator_desc shell;
        shell.id = m_env.new_oid();
        shell.schema = sc;
        shell.name = other.last();
        shell.left = l;
        shell.right = r;
        shell.owner = m_cx.user;
        (commutator ? shell.commutator : shell.negator) = d.id;
        catalog::put_operator(shell, ch);
        out = shell.id;
        return true;
    };
    if (!link(s.commutator, true, d.commutator) || !link(s.negator, false, d.negator))
        return false;
    if (old)
    {
        d.commutator = d.commutator ? d.commutator : old->commutator;
        d.negator = d.negator ? d.negator : old->negator;
    }
    catalog::put_operator(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::drop_operators(const ast::drop_statement& s)
{
    for (size_t i = 0; i < s.names.size(); ++i)
    {
        const ast::qname& n = s.names[i];
        const auto& sig = *s.signatures[i];
        type_oid l = 0, r = 0;
        if ((!sig[0].name.parts.empty() && !operator_type(sig[0], l)) || !operator_type(sig[1], r))
            return false;
        const operator_desc* o = operator_named(n, l, r);
        if (!o || !o->function)
        {
            resolved res;
            db_error ignored;
            if (!o && (n.parts.size() <= 1 || n.parts[0] == "pg_catalog") && resolve_operator(n.last(), l, r, res, ignored) &&
                res.func && res.func->args == (l ? std::vector<type_oid>{l, r} : std::vector<type_oid>{r}))
            {
                operator_desc b;
                b.name = n.last();
                b.left = l;
                b.right = r;
                b.schema = pg_catalog_namespace;
                return fail("2BP01", "cannot drop " + operator_text(b) + " because it is required by the database system");
            }
            if (!o && s.if_exists)
            {
                notice("operator " + n.last() + " does not exist, skipping");
                continue;
            }
            if (!o)
                return fail("42883", "operator does not exist: " +
                                         (l ? format_type(*m_cur, l, -1, m_cx.search_path) + " " : std::string()) +
                                         n.last() + " " + format_type(*m_cur, r, -1, m_cx.search_path));
        }
        if (!must_own(o->owner, "operator", o->name))
            return false;
        const oid id = o->id;
        std::vector<catalog_change> ch;
        for (const operator_desc& x : m_cur->operators())
            if (x.id != id && (x.commutator == id || x.negator == id))
            {
                operator_desc k = x;
                k.commutator = k.commutator == id ? 0 : k.commutator;
                k.negator = k.negator == id ? 0 : k.negator;
                catalog::put_operator(k, ch);
            }
        catalog::drop_operator(id, ch);
        apply(std::move(ch));
    }
    m_out.view = m_cur;
    return true;
}

bool ddl::create_cast(const ast::create_cast_statement& s)
{
    m_out.tag = "CREATE CAST";
    type_ref src, dst;
    if (!function_type(s.source, src) || !function_type(s.target, dst))
        return false;
    cast_desc d;
    d.source = src.oid;
    d.target = dst.oid;
    d.context = s.context;
    for (const type_ref t : {src, dst})
        if (const type_info* ti = type_of(t.oid); !ti || ti->cat == category::pseudo)
            return fail("42809", std::string(t.oid == src.oid ? "source" : "target") + " data type " +
                                     format_type(*m_cur, t.oid, -1, m_cx.search_path) + " is a pseudo-type", s.loc);
    {
        const principal p = who();
        if (!p.superuser && !p.has(type_owner(d.source)) && !p.has(type_owner(d.target)))
            return fail("42501", "must be owner of type " + format_type(*m_cur, d.source, -1, m_cx.search_path) +
                                     " or type " + format_type(*m_cur, d.target, -1, m_cx.search_path), s.loc);
    }
    using M = ast::create_cast_statement::method;
    if (s.how == M::function)
    {
        d.method = 'f';
        int matches = 0;
        std::optional<std::vector<type_oid>> sig;
        if (s.signature)
        {
            sig.emplace();
            for (const ast::type_name& tn : *s.signature)
            {
                type_ref t;
                if (!function_type(tn, t))
                    return false;
                sig->push_back(t.oid);
            }
        }
        const function_desc* f = find_function(*m_cur, m_cx.search_path, s.function.parts, sig ? &*sig : nullptr, matches);
        if (!f)
        {
            std::string shown;
            for (const type_oid t : sig ? *sig : std::vector<type_oid>{})
                shown += (shown.empty() ? "" : ", ") + format_type(*m_cur, t, -1, m_cx.search_path);
            return fail("42883", sig ? "function " + s.function.last() + "(" + shown + ") does not exist"
                                     : "could not find a function named \"" + s.function.last() + "\"", s.loc);
        }
        if (!sig && matches > 1)
            return fail("42725", "function name \"" + s.function.last() + "\" is not unique", s.loc);
        const std::vector<type_oid> args = f->signature();
        if (args.empty() || args.size() > 3)
            return fail("42P17", "cast function must take one to three arguments", s.loc);
        const auto binary = [](type_oid a, type_oid b) {
            const cast_info* c = find_cast(a, b);
            return a == b || (c && c->how == cast_info::method::binary);
        };
        if (!binary(d.source, args[0]))
            return fail("42P17", "argument of cast function must match or be binary-coercible from source data type",
                        s.loc);
        if (args.size() > 1 && args[1] != types::int4)
            return fail("42P17", "second argument of cast function must be type integer", s.loc);
        if (args.size() > 2 && args[2] != types::bool_)
            return fail("42P17", "third argument of cast function must be type boolean", s.loc);
        if (!binary(f->result.oid, d.target))
            return fail("42P17", "return data type of cast function must match or be binary-coercible to target data "
                                 "type", s.loc);
        if (f->returns_set)
            return fail("42P17", "cast function must not return a set", s.loc);
        d.function = f->id;
    }
    else if (s.how == M::binary)
    {
        d.method = 'b';
        if (!who().superuser)
            return fail("42501", "must be superuser to create a cast WITHOUT FUNCTION", s.loc);
        const type_info* a = type_of(d.source);
        const type_info* b = type_of(d.target);
        if (!a || !b || a->rep != b->rep || a->length != b->length)
            return fail("42P17", "source and target data types are not physically compatible", s.loc);
    }
    else
        d.method = 'i';
    if (d.source == d.target && d.method != 'f')
        return fail("42P17", "source data type and target data type are the same", s.loc);
    // An I/O conversion is no pg_cast row, so a cast may stand in for it.
    if (const cast_info* b = find_cast(d.source, d.target);
        (b && b->how != cast_info::method::io) || m_cur->cast(d.source, d.target))
        return fail("42710", "cast from type " + format_type(*m_cur, d.source, -1, m_cx.search_path) + " to type " +
                                 format_type(*m_cur, d.target, -1, m_cx.search_path) + " already exists", s.loc);
    d.id = m_env.new_oid();
    std::vector<catalog_change> ch;
    catalog::put_cast(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::drop_cast(const ast::drop_statement& s)
{
    const auto& sig = *s.signatures[0];
    type_ref src, dst;
    if (!function_type(sig[0], src) || !function_type(sig[1], dst))
        return false;
    const cast_desc* c = m_cur->cast(src.oid, dst.oid);
    if (!c)
    {
        if (const cast_info* b = find_cast(src.oid, dst.oid); b && b->how != cast_info::method::io)
            return fail("2BP01", "cannot drop " + cast_text(src.oid, dst.oid) +
                                     " because it is required by the database system");
        const std::string what = "cast from type " + format_type(*m_cur, src.oid, -1, m_cx.search_path) + " to type " +
                                 format_type(*m_cur, dst.oid, -1, m_cx.search_path) + " does not exist";
        if (s.if_exists)
        {
            notice(what + ", skipping");
            m_out.view = m_cur;
            return true;
        }
        return fail("42704", what);
    }
    const principal p = who();
    if (!p.superuser && !p.has(type_owner(c->source)) && !p.has(type_owner(c->target)))
        return fail("42501", "must be owner of type " + format_type(*m_cur, c->source, -1, m_cx.search_path) +
                                 " or type " + format_type(*m_cur, c->target, -1, m_cx.search_path));
    std::vector<catalog_change> ch;
    catalog::drop_cast(c->id, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::function_named(const ast::qname& n, const std::vector<ast::type_name>* signature,
                         bool missing_ok, const function_desc*& out, std::string& shown)
{
    std::optional<std::vector<type_oid>> sig;
    shown = n.last() + "(";
    if (signature)
    {
        sig.emplace();
        for (const ast::type_name& tn : *signature)
        {
            type_ref t;
            if (!function_type(tn, t))
                return false;
            shown += (sig->empty() ? "" : ", ") +
                     (t.oid == trigger_type_oid ? std::string("trigger") : format_type(t.oid, -1));
            sig->push_back(t.oid);
        }
    }
    shown += ")";
    int matches = 0;
    out = find_function(*m_cur, m_cx.search_path, n.parts, sig ? &*sig : nullptr, matches);
    if (!out)
    {
        if (missing_ok)
            return true;
        if (!sig)
            return fail("42883", "could not find a function named \"" + n.last() + "\"", n.loc);
        return fail("42883", "function " + shown + " does not exist", n.loc);
    }
    if (!sig && matches > 1)
        return fail("42725", "function name \"" + n.last() + "\" is not unique\nHINT:  Specify the argument list "
                             "to select the function unambiguously.", n.loc);
    return true;
}

bool ddl::alter_function(const ast::alter_function_statement& s)
{
    using A = ast::alter_function_statement::action;
    m_out.tag = s.procedure ? "ALTER PROCEDURE" : "ALTER FUNCTION";
    const function_desc* found = nullptr;
    std::string shown;
    if (!function_named(s.name, s.signature ? &*s.signature : nullptr, false, found, shown))
        return false;
    function_desc d = *found;
    if (s.act == A::owner)
    {
        std::string to;
        if (!role_name(*s.owner, to, false))
            return false;
        if (to == d.owner)
        {
            m_out.view = m_cur;
            return true;
        }
        const principal p = who();
        if (!p.superuser)
        {
            if (!must_own(d.owner, "function", d.name))
                return false;
            if (!member_of(rcat(), p.user, to, false))
                return fail("42501", "must be able to SET ROLE \"" + to + "\"");
        }
        d.owner = to;
    }
    else
    {
        if (!must_own(d.owner, "function", d.name))
            return false;
        if (s.act == A::rename)
            d.name = s.new_name;
        else
        {
            const schema_desc* sc = find_schema(m_cx, s.new_name);
            if (!sc)
                return fail("3F000", "schema \"" + s.new_name + "\" does not exist", s.loc);
            d.schema = sc->id;
        }
        // Another of that name and signature where it would land.
        for (const function_desc& o : m_cur->functions())
            if (o.id != d.id && o.schema == d.schema && o.name == d.name && o.signature() == d.signature())
            {
                const schema_desc* sc = m_cur->schema(d.schema);
                return fail("42723", "function " + function_signature(*m_cur, d, {}) + " already exists in schema \"" +
                                         (sc ? sc->name : std::string()) + "\"");
            }
    }
    std::vector<catalog_change> ch;
    catalog::put_function(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::truncate(const ast::truncate_statement& s)
{
    m_out.tag = "TRUNCATE TABLE";
    std::vector<const relation_desc*> tables;
    for (const ast::qname& n : s.tables)
    {
        const relation_desc* r = lookup(n, false, "relation");
        if (!r)
            return false;
        if (r->k != relation_desc::kind::table && r->k != relation_desc::kind::partitioned)
            return fail("42809", "\"" + r->name + "\" is not a table", n.loc);
        // TRUNCATE is a right of its own, as in Postgres, not the owner's alone.
        bind_error re;
        if (!check_relation_rights(m_cx, *r, acl::truncate, re))
            return fail(re.sqlstate, re.message);
        if (r->k == relation_desc::kind::table && !not_in_use(*r, "TRUNCATE"))
            return false;
        // A partitioned table is truncated as its partitions, the ones below them too.
        std::vector<const relation_desc*> todo{r};
        while (!todo.empty())
        {
            const relation_desc* t = todo.back();
            todo.pop_back();
            if (std::find(tables.begin(), tables.end(), t) != tables.end())
                continue;
            tables.push_back(t);
            if (t->k == relation_desc::kind::partitioned)
                for (const relation_desc* p : m_cur->partitions(t->id))
                {
                    if (p->k == relation_desc::kind::table && !not_in_use(*p, "TRUNCATE"))
                        return false;
                    todo.push_back(p);
                }
        }
    }
    // A table another one references can only go with it (or with CASCADE, which takes the other along).
    for (size_t i = 0; i < tables.size(); ++i)
        for (const relation_desc* child : m_cur->referencing(tables[i]->id))
            if (std::find(tables.begin(), tables.end(), child) == tables.end())
            {
                if (!s.cascade)
                    return fail("0A000", "cannot truncate a table referenced in a foreign key constraint\nDETAIL:  Table "
                                         "\"" + child->name + "\" references \"" + tables[i]->name + "\".\nHINT:  "
                                         "Truncate table \"" + child->name + "\" at the same time, or use TRUNCATE ... "
                                         "CASCADE.");
                notice("truncate cascades to table \"" + child->name + "\"");
                tables.push_back(child);
            }
    // Each table and index gets a new, empty tree; the old ones go with the commit, as a new relfilenode in Postgres.
    for (const relation_desc* t : tables)
    {
        if (t->k == relation_desc::kind::partitioned)
        {
            if (s.restart_identity)
                for (const auto& q : m_cur->relations())
                    if (q->k == relation_desc::kind::sequence && q->sequence && q->sequence->owned_by_relation == t->id)
                        m_out.sequence_sets.emplace_back(q->sequence->state, q->sequence->start);
            continue;
        }
        relation_desc r = *t;
        m_out.dropped.push_back(r.tree);
        r.tree = m_env.create_tree();
        for (index_desc& x : r.indexes)
        {
            if (x.primary)
                x.tree = r.tree;
            else
            {
                m_out.dropped.push_back(x.tree);
                x.tree = m_env.create_tree();
            }
        }
        r.rows = -1;
        m_out.truncated.push_back(r.tree);
        put(r);
        if (s.restart_identity)
            for (const auto& q : m_cur->relations())
                if (q->k == relation_desc::kind::sequence && q->sequence && q->sequence->owned_by_relation == r.id)
                    m_out.sequence_sets.emplace_back(q->sequence->state, q->sequence->start);
    }
    m_out.view = m_cur;
    return true;
}

// The index a REPACK, CLUSTER or CLUSTER ON follows: the named one, or the one marked before when no name is given;
// it must hold every row in an order (check_index_is_clusterable).
bool ddl::cluster_index_of(const relation_desc& r, const std::string& name, oid& out)
{
    const index_desc* x = nullptr;
    if (name.empty())
    {
        for (const index_desc& i : r.indexes)
            if (i.id == r.cluster_index)
                x = &i;
        if (!x)
            return fail("42704", "there is no previously clustered index for table \"" + r.name + "\"");
    }
    else
    {
        for (const index_desc& i : r.indexes)
            if (i.name == name)
                x = &i;
        if (!x)
        {
            for (const auto& o : m_cur->relations())
                if (o->schema == r.schema)
                    for (const index_desc& i : o->indexes)
                        if (i.name == name)
                            return fail("42809", "\"" + name + "\" is not an index for table \"" + r.name + "\"");
            return fail("42704", "index \"" + name + "\" for table \"" + r.name + "\" does not exist");
        }
    }
    if (!x->method.empty())
        return fail("0A000", "cannot cluster on index \"" + x->name + "\" because access method does not support clustering");
    if (x->where_sql)
        return fail("0A000", "cannot cluster on partial index \"" + x->name + "\"");
    if (!x->valid)
        return fail("0A000", "cannot cluster on invalid index \"" + x->name + "\"");
    out = x->id;
    return true;
}

bool ddl::vacuum_full(const ast::vacuum_statement& s)
{
    using cmd = ast::vacuum_statement::command;
    m_out.tag = s.cmd == cmd::repack ? "REPACK" : s.cmd == cmd::cluster ? "CLUSTER" : "VACUUM";
    if (!s.full || s.tables.size() != 1)
        return fail("XX000", "VACUUM FULL rebuilds one table at a time");
    const relation_desc* t = lookup(s.tables[0].first, false, "relation");
    if (!t)
        return false;
    if (t->k != relation_desc::kind::table && t->k != relation_desc::kind::materialized_view)
        return fail("42809", "\"" + t->name + (s.cmd == cmd::vacuum ? "\" is not a table" : "\" is not a table or materialized view"));
    if (!not_in_use(*t, m_out.tag))
        return false;
    // The table and each index in trees of their own, as cluster_rel gives them a new relfilenode; the rows move
    // under the keys they had, the indexes are filled again, and the old trees go with the commit.
    relation_desc r = *t;
    if (s.index && !cluster_index_of(r, *s.index, r.cluster_index))
        return false;
    m_out.rewrites.push_back({nullptr, r.tree, true});
    m_out.dropped.push_back(r.tree);
    r.tree = m_env.create_tree();
    for (index_desc& x : r.indexes)
    {
        if (x.primary)
            x.tree = r.tree;
        else
        {
            m_out.dropped.push_back(x.tree);
            x.tree = m_env.create_tree();
            m_out.fills.push_back({nullptr, x.id});
        }
    }
    put(r);
    const auto now = shared(r);
    m_out.rewrites.back().table = now;
    for (auto& f : m_out.fills)
        f.table = now;
    m_out.view = m_cur;
    return true;
}

// REINDEX INDEX and TABLE: each index in a tree of its own filled again from its table's rows, as reindex_index gives
// it a new relfilenode; a primary key is the table's own tree, which VACUUM FULL rebuilds.
bool ddl::reindex(const ast::vacuum_statement& s)
{
    m_out.tag = "REINDEX";
    if (s.tables.size() != 1 || (s.target != "index" && s.target != "table"))
        return fail("XX000", "REINDEX rebuilds the indexes of one table or one index at a time");
    const ast::qname& n = s.tables[0].first;
    // By table: the indexes to build again, all of them when the set is empty.
    std::map<oid, std::set<oid>> todo;
    const auto add_parts = [&](const auto& self, oid table, const std::set<oid>& parents) -> void {
        for (const auto& p : m_cur->relations())
            if (p->partition_of == table)
            {
                std::set<oid> mine;
                for (const index_desc& x : p->indexes)
                    if (parents.empty() || parents.count(x.parent))
                        mine.insert(x.id);
                if (!parents.empty() && mine.empty())
                    continue;
                todo[p->id].insert(mine.begin(), mine.end());
                self(self, p->id, parents.empty() ? std::set<oid>{} : mine);
            }
    };
    // RangeVarGetRelidExtended's errors, which point at no position.
    const auto relation = [&]() -> const relation_desc* {
        if (n.parts.size() == 2 && n.parts[0] != "pg_temp" && !m_cur->schema(n.parts[0]))
            return fail("3F000", "schema \"" + n.parts[0] + "\" does not exist"), nullptr;
        const relation_desc* r = lookup(n, true, "relation");
        if (!r && m_err.sqlstate.empty())
            fail("42P01", "relation \"" + n.last() + "\" does not exist");
        return r;
    };
    const relation_desc* t = nullptr;
    if (s.target == "index")
    {
        const index_desc* x = index_named(n, t);
        if (!x)
        {
            if (const relation_desc* r = relation())
                return fail("42809", "\"" + r->name + "\" is not an index");
            return false;
        }
        if (bind_error re; !check_relation_rights(m_cx, *t, acl::maintain, re))
            return fail("42501", "permission denied for index " + x->name);
        todo[t->id].insert(x->id);
        if (t->k == relation_desc::kind::partitioned)
            add_parts(add_parts, t->id, {x->id});
    }
    else
    {
        t = relation();
        if (!t)
        {
            // An index named where a table is asked for, which pg_class finds under the one name.
            const relation_desc* owner_rel = nullptr;
            if (m_err.sqlstate == "42P01" && index_named(n, owner_rel))
            {
                m_err = {};
                return fail("42809", "\"" + n.last() + "\" is not a table or materialized view");
            }
            return false;
        }
        if (t->k != relation_desc::kind::table && t->k != relation_desc::kind::materialized_view &&
            t->k != relation_desc::kind::partitioned && t->k != relation_desc::kind::system)
            return fail("42809", "\"" + t->name + "\" is not a table or materialized view");
        if (bind_error re; !check_relation_rights(m_cx, *t, acl::maintain, re))
            return fail("42501", std::string("permission denied for ") +
                                     (t->k == relation_desc::kind::materialized_view ? "materialized view " : "table ") + t->name);
        todo[t->id];
        if (t->k == relation_desc::kind::partitioned)
            add_parts(add_parts, t->id, {});
    }
    // The catalogs are no trees of their own here: nothing to build.
    if (t->k == relation_desc::kind::system)
    {
        m_out.view = m_cur;
        return true;
    }
    size_t built = 0;
    for (const auto& [id, which] : todo)
    {
        const relation_desc* cur = m_cur->relation(id);
        if (!cur || cur->k == relation_desc::kind::partitioned)
            continue;
        if (!not_in_use(*cur, "REINDEX"))
            return false;
        relation_desc r = *cur;
        const size_t first = m_out.fills.size();
        for (index_desc& x : r.indexes)
        {
            if (!which.empty() && !which.count(x.id))
                continue;
            ++built;
            if (x.primary)
                continue;
            m_out.dropped.push_back(x.tree);
            x.tree = m_env.create_tree();
            x.valid = true;
            m_out.fills.push_back({nullptr, x.id});
        }
        if (first == m_out.fills.size())
            continue;
        put(r);
        const auto now = shared(r);
        for (size_t i = first; i < m_out.fills.size(); ++i)
            m_out.fills[i].table = now;
    }
    if (s.target == "table" && built == 0)
        notice("table \"" + t->name + (s.concurrently ? "\" has no indexes that can be reindexed concurrently"
                                                      : "\" has no indexes to reindex"));
    m_out.view = m_cur;
    return true;
}

bool ddl::drop_primary_key(relation_desc& r)
{
    const index_desc* pk = r.primary();
    if (!pk)
        return true;
    const auto key = std::find_if(r.constraints.begin(), r.constraints.end(),
                                  [&](const constraint_desc& k) { return k.k == constraint_desc::kind::primary; });
    const std::string name = key != r.constraints.end() ? key->name : pk->name;
    // A foreign key over the key's columns depends on its index, as Postgres records it.
    for (const auto& o : m_cur->relations())
        for (const constraint_desc& k : o->constraints)
            if (k.k == constraint_desc::kind::foreign && k.ref_relation == r.id && k.ref_columns == pk->columns)
            {
                fail("2BP01", "cannot drop constraint " + name + " on table " + r.name + " because other objects depend on it");
                m_err.detail = "constraint " + k.name + " on table " + o->name + " depends on index " + pk->name;
                m_err.hint = "Use DROP ... CASCADE to drop the dependent objects too.";
                return false;
            }
    const oid pk_id = pk->id;
    m_out.rewrites.push_back({nullptr, r.tree});
    m_out.dropped.push_back(r.tree);
    r.tree = m_env.create_tree();
    r.hidden_key = true;
    r.rowid_state = m_env.create_tree();
    std::erase_if(r.indexes, [&](const index_desc& x) { return x.id == pk_id; });
    std::erase_if(r.constraints, [&](const constraint_desc& k) { return k.index == pk_id; });
    for (index_desc& ix : r.indexes)
    {
        m_out.dropped.push_back(ix.tree);
        ix.tree = m_env.create_tree();
        m_out.fills.push_back({nullptr, ix.id});
    }
    return true;
}

bool ddl::column_collation(const ast::qname& n, type_ref t, oid& out)
{
    const type_info* ti = type_of(t.oid);
    const type_oid base = ti && ti->cat == category::array ? ti->element : t.oid;
    if (base != types::text && base != types::varchar && base != types::bpchar && base != types::name)
        return fail("42804", "collations are not supported by type " + format_type(t.oid, -1));
    if (!collation_named(m_cx, n, out))
        return fail("42704", "collation \"" + n.last() + "\" for encoding \"UTF8\" does not exist", n.loc);
    return true;
}

// CREATE COLLATION: an ICU locale with its rules and determinism, or a copy of another collation (DefineCollation).
bool ddl::create_collation(const ast::create_collation_statement& s)
{
    m_out.tag = "CREATE COLLATION";
    collation_desc d;
    std::string name;
    bool temp = false;
    if (!creation_schema(s.name, d.schema, name, temp))
        return false;
    if (m_cur->collation(d.schema, name) || (d.schema == pg_catalog_namespace && predefined_collation_named(name)))
    {
        if (!s.if_not_exists)
            return fail("42710", "collation \"" + name + "\" already exists", s.loc);
        notice("collation \"" + name + "\" already exists, skipping");
        return true;
    }
    d.name = name;
    d.owner = m_cx.user;
    std::string provider = "libc", locale;
    std::optional<std::string> lc_collate;
    if (s.from)
    {
        oid from = 0;
        if (!collation_named(m_cx, *s.from, from))
            return fail("42704", "collation \"" + s.from->last() + "\" for encoding \"UTF8\" does not exist", s.from->loc);
        if (const collation_desc* c = m_cur->collation(from))
            provider = c->provider == 'b' ? "builtin" : c->provider == 'c' ? "libc" : "icu", locale = c->locale,
            d.rules = c->rules, d.deterministic = c->deterministic;
        else if (const collator* c = collator_of(from ? from : collations::default_))
        {
            // The default collation cannot be copied, as Postgres refuses it.
            if (c->provider == 'd' || !from)
                return fail("42809", "collation \"default\" cannot be copied");
            provider = c->provider == 'b' ? "builtin" : c->provider == 'c' ? "libc" : "icu";
            locale = c->locale.empty() ? c->name : c->locale;
            d.rules = c->rules;
            d.deterministic = c->deterministic;
        }
    }
    else
    {
        for (const ast::option& o : s.options)
        {
            const auto text = [&] { return o.k == ast::option::kind::none ? std::string() : o.value; };
            if (o.name == "provider")
                provider = text();
            else if (o.name == "locale")
                locale = text();
            else if (o.name == "lc_collate")
                lc_collate = text();
            else if (o.name == "rules")
                d.rules = text();
            // The version is ICU's own, whatever one is given (pg_dump's --binary-upgrade alone writes it).
            else if (o.name == "lc_ctype" || o.name == "version")
                continue;
            else if (o.name == "deterministic")
            {
                const std::string v = text();
                if (v != "true" && v != "false" && v != "on" && v != "off" && v != "1" && v != "0" && !v.empty())
                    return fail("22023", "deterministic requires a Boolean value", o.loc);
                d.deterministic = v.empty() || v == "true" || v == "on" || v == "1";
            }
            else
                return fail("42601", "collation attribute \"" + o.name + "\" not recognized", o.loc);
        }
        if (locale.empty() && lc_collate)
            locale = *lc_collate;
    }
    if (provider != "icu" && provider != "libc" && provider != "builtin")
        return fail("22023", "unrecognized collation provider: " + provider);
    if (!d.deterministic && provider != "icu")
        return fail("0A000", "nondeterministic collations not supported with this provider");
    if (!d.rules.empty() && provider != "icu")
        return fail("0A000", "ICU rules cannot be specified unless locale provider is ICU");
    if (locale.empty())
        return fail("42P17", "parameter \"locale\" must be specified");
    if (provider == "icu")
    {
        std::string why;
        const std::string tag = icu_language_tag(locale, why);
        if (tag.empty())
            return fail("22023", "could not open collator for locale \"" + locale + "\": " + why);
        if (tag != locale && !s.from)
            notice("using standard form \"" + tag + "\" for ICU locale \"" + locale + "\"");
        d.provider = 'i';
        d.locale = tag;
    }
    else if (provider == "builtin")
    {
        if (locale != "C" && locale != "C.UTF-8" && locale != "PG_UNICODE_FAST")
            return fail("22023", "invalid locale name \"" + locale + "\" for builtin provider");
        d.provider = 'b';
        d.locale = locale;
    }
    else
    {
        // A libc locale's order is the C library's, which this engine does not keep: C and POSIX alone.
        if (locale != "C" && locale != "POSIX")
            return fail("0A000", "a libc collation other than C or POSIX is not supported; use provider = icu");
        d.provider = 'c';
        d.locale = locale;
    }
    oid db = 0;
    if (m_cx.global)
        if (const database_desc* g = m_cx.global->database(m_cx.database_name))
            db = g->id;
    // A collator is known by its OID in every database of the process: the database's OID is part of it.
    const oid base = 0x20000000u | ((db % 16383 + 1) << 16);
    for (oid n = static_cast<oid>(m_env.new_oid() % 65535 + 1), tries = 0; tries < 65535 && !d.id;
         ++tries, n = n % 65535 + 1)
        if (!m_cur->collation(base | n))
            d.id = base | n;
    if (!d.id)
        return fail("54000", "this database holds as many collations as it can", s.loc);
    if (d.provider == 'i')
    {
        std::string why;
        if (!register_collation(d, why))
            return fail("22023", "could not open collator for locale \"" + d.locale + "\": " + why);
        if (const collator* c = collator_of(d.id))
            d.version = c->version();
    }
    else if (d.provider == 'b')
        d.version = "1";
    std::vector<catalog_change> ch;
    catalog::put_collation(d, ch);
    apply(std::move(ch));
    return true;
}

// ALTER COLLATION: OWNER TO, RENAME TO, SET SCHEMA, REFRESH VERSION (AlterCollation and the generic ALTERs).
bool ddl::alter_collation(const ast::alter_rename_statement& s)
{
    m_out.tag = "ALTER COLLATION";
    oid id = 0;
    const collation_desc* found = collation_named(m_cx, s.name, id) ? m_cur->collation(id) : nullptr;
    if (!found)
    {
        if (id)
            return fail("42501", "must be owner of collation " + s.name.last());
        return fail("42704", "collation \"" + s.name.last() + "\" for encoding \"UTF8\" does not exist", s.name.loc);
    }
    collation_desc d = *found;
    if (s.owner)
    {
        std::string to;
        if (!role_name(*s.owner, to, false))
            return false;
        const principal p = who();
        if (to != d.owner && !p.superuser &&
            (!must_own(d.owner, "collation", d.name) || !member_of(rcat(), p.user, to, false)))
            return m_err.sqlstate.empty() ? fail("42501", "must be able to SET ROLE \"" + to + "\"") : false;
        d.owner = to;
    }
    else if (!must_own(d.owner, "collation", d.name))
        return false;
    else if (s.refresh_version)
    {
        const collator* c = collator_of(d.id);
        const std::string now = c ? c->version() : d.version;
        if (now != d.version)
            notice("changing version from " + d.version + " to " + now);
        else
            notice("version has not changed");
        d.version = now;
    }
    else if (!s.new_schema.empty())
    {
        const schema_desc* sc = find_schema(m_cx, s.new_schema);
        if (!sc)
            return fail("3F000", "schema \"" + s.new_schema + "\" does not exist");
        if (m_cur->collation(sc->id, d.name))
            return fail("42710", "collation \"" + d.name + "\" for encoding \"UTF8\" already exists in schema \"" +
                                     s.new_schema + "\"");
        d.schema = sc->id;
    }
    else
    {
        if (m_cur->collation(d.schema, s.new_name))
            return fail("42710", "collation \"" + s.new_name + "\" for encoding \"UTF8\" already exists in schema \"" +
                                     schema_of(d.schema) + "\"");
        // An index part names its collation, so it follows the new name.
        for (const auto& r : m_cur->relations())
            if (std::any_of(r->indexes.begin(), r->indexes.end(), [&](const index_desc& x) {
                    return std::find(x.collation.begin(), x.collation.end(), d.name) != x.collation.end();
                }))
            {
                relation_desc t = *r;
                for (index_desc& x : t.indexes)
                    std::replace(x.collation.begin(), x.collation.end(), d.name, s.new_name);
                put(t);
            }
        d.name = s.new_name;
    }
    std::vector<catalog_change> ch;
    catalog::put_collation(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::drop_collation(const ast::qname& n, bool if_exists, bool cascade)
{
    oid id = 0;
    const collation_desc* found = collation_named(m_cx, n, id) ? m_cur->collation(id) : nullptr;
    if (!found)
    {
        if (id || n.last() == "default")
            return fail("2BP01", "cannot drop collation " + n.last() + " because it is required by the database system");
        if (if_exists)
        {
            notice("collation \"" + n.last() + "\" does not exist, skipping");
            return true;
        }
        return fail("42704", "collation \"" + n.last() + "\" for encoding \"UTF8\" does not exist", n.loc);
    }
    if (!must_own(found->owner, "collation", found->name))
        return false;
    const collation_desc d = *found;
    // The columns of tables, the domains and the indexes that order by it, as pg_depend lists them; a table whose
    // partition key compares in it goes whole, its columns and partitions with it.
    std::vector<std::string> users;
    std::vector<std::pair<oid, std::string>> columns;
    std::vector<oid> keyed;
    const auto keyed_by = [&](const relation_desc& r) {
        return r.partitioning && std::find(r.partitioning->collations.begin(), r.partitioning->collations.end(),
                                           d.id) != r.partitioning->collations.end();
    };
    const auto goes_whole = [&](const relation_desc& r) {
        for (const relation_desc* x = &r; x; x = x->partition_of ? m_cur->relation(x->partition_of) : nullptr)
            if (keyed_by(*x))
                return true;
        return false;
    };
    for (const auto& r : m_cur->relations())
    {
        if (keyed_by(*r))
        {
            users.push_back("table " + r->name);
            keyed.push_back(r->id);
        }
        if (goes_whole(*r))
            continue;
        for (const column_desc& c : r->columns)
            if (!c.dropped && c.collation == d.id)
            {
                users.push_back("column " + c.name + " of " + relation_kind_name(*r) + " " + r->name);
                columns.emplace_back(r->id, c.name);
            }
        for (const index_desc& x : r->indexes)
            if (std::find(x.collation.begin(), x.collation.end(), d.name) != x.collation.end())
                users.push_back("index " + x.name);
    }
    for (const domain_desc& x : m_cur->domains())
        if (x.collation == d.id)
            users.push_back("type " + x.name);
    if (!users.empty() && !cascade)
    {
        std::string detail;
        for (const std::string& u : users)
            detail += (detail.empty() ? "" : "\n") + u + " depends on collation " + d.name;
        return fail("2BP01", "cannot drop collation " + d.name + " because other objects depend on it\nDETAIL:  " +
                                 detail + "\nHINT:  Use DROP ... CASCADE to drop the dependent objects too.");
    }
    if (users.size() == 1)
        notice("drop cascades to " + users[0]);
    else if (!users.empty())
    {
        std::string all;
        for (const std::string& u : users)
            all += (all.empty() ? "" : "\n") + ("drop cascades to " + u);
        notice("drop cascades to " + std::to_string(users.size()) + " other objects\nDETAIL:  " + all);
    }
    std::set<oid> gone;
    for (const oid t : keyed)
        if (const relation_desc* now = m_cur->relation(t); now && !gone.count(t) && !drop_relation(*now, true, gone))
            return false;
    // A column goes as ALTER TABLE ... DROP COLUMN ... CASCADE takes it; a domain or an index ordered by it too.
    for (const auto& [rid, col] : columns)
    {
        const relation_desc* now = m_cur->relation(rid);
        if (!now || !now->column(col, false))
            continue;
        ast::alter_table_statement a;
        a.loc = n.loc;
        a.name.parts = {schema_of(now->schema), now->name};
        a.name.loc = n.loc;
        ast::alter_table_cmd cmd;
        cmd.t = ast::alter_table_cmd::type::drop_column;
        cmd.name = col;
        cmd.cascade = true;
        a.cmds.push_back(std::move(cmd));
        const std::string tag = m_out.tag;
        if (!alter_table(a))
            return false;
        m_out.tag = tag;
    }
    for (const auto& r : m_cur->relations())
        for (const index_desc& x : r->indexes)
            if (std::find(x.collation.begin(), x.collation.end(), d.name) != x.collation.end())
            {
                relation_desc t = *r;
                std::erase_if(t.indexes, [&](const index_desc& i) { return i.id == x.id; });
                std::vector<catalog_change> ich;
                catalog::put_relation(t, ich);
                apply(std::move(ich));
                break;
            }
    for (const domain_desc& x : std::vector<domain_desc>(m_cur->domains()))
        if (x.collation == d.id && !drop_domain(ast::qname{{schema_of(x.schema), x.name}, n.loc}, true, true))
            return false;
    std::vector<catalog_change> ch;
    catalog::drop_collation(d.id, ch);
    apply(std::move(ch));
    return true;
}

// ALTER INDEX: an index lives in its table's entry, so it is found among the tables' indexes, as DROP INDEX finds it.
bool ddl::alter_index(const ast::alter_table_statement& s)
{
    m_out.tag = "ALTER INDEX";
    const relation_desc* owner_rel = nullptr;
    const index_desc* x = index_named(s.name, owner_rel);
    if (!x)
        return fail("42P01", "relation \"" + s.name.last() + "\" does not exist", s.name.loc);
    if (!owner(*owner_rel))
        return false;
    relation_desc r = *owner_rel;
    const oid id = x->id;
    for (const ast::alter_table_cmd& c : s.cmds)
    {
        using T = ast::alter_table_cmd::type;
        switch (c.t)
        {
        case T::rename_table:
        {
            if (name_taken(r.schema, c.new_name))
                return fail("42P07", "relation \"" + c.new_name + "\" already exists");
            for (index_desc& i : r.indexes)
                if (i.id == id)
                    i.name = c.new_name;
            // The constraint the index holds is renamed with it, as RenameRelationInternal does.
            for (constraint_desc& k : r.constraints)
                if (k.index == id && (k.k == constraint_desc::kind::primary || k.k == constraint_desc::kind::unique ||
                                      k.k == constraint_desc::kind::exclusion))
                    k.name = c.new_name;
            break;
        }
        // SET and RESET change reloptions, a name set again replacing its value.
        case T::set_options:
        case T::reset_options:
        {
            std::vector<std::string> given;
            const auto ix = std::find_if(r.indexes.begin(), r.indexes.end(), [&](const index_desc& i) { return i.id == id; });
            const bool gin = ix != r.indexes.end() && gist::keyed_items(ix->method);
            if (c.t == T::set_options &&
                !(gin ? gin_options(c.options, given, ix->method == "gist") : index_options(c.options, given)))
                return false;
            for (index_desc& i : r.indexes)
                if (i.id == id)
                    for (const ast::option& o : c.options)
                    {
                        std::erase_if(i.options, [&](const std::string& v) { return v.starts_with(o.name + "="); });
                        for (const std::string& v : given)
                            if (v.starts_with(o.name + "="))
                                i.options.push_back(v);
                    }
            break;
        }
        // What only tunes how Postgres stores the index: accepted, as pg_dump writes it.
        case T::set_tablespace:
        case T::set_statistics: break;
        // A partition's index becomes part of this partitioned one (pg_dump writes each so), as ATExecAttachPartitionIdx.
        case T::attach_partition:
        {
            const relation_desc* child_rel = nullptr;
            const index_desc* y = index_named(c.target, child_rel);
            if (!y)
                return fail("42P01", "relation \"" + c.target.last() + "\" does not exist", c.target.loc);
            const std::string head = "cannot attach index \"" + y->name + "\" as a partition of index \"" + x->name + "\"";
            const auto refuse = [&](std::string detail) {
                fail("42P17", head);
                m_err.detail = std::move(detail);
                return false;
            };
            if (r.k != relation_desc::kind::partitioned)
                return fail("42809", "\"" + x->name + "\" is not a partitioned index");
            if (y->parent == id)
                break;
            if (y->parent)
                return refuse("Index \"" + y->name + "\" is already attached to another index.");
            if (child_rel->partition_of != r.id)
                return refuse("Index \"" + y->name + "\" is not an index on any partition of table \"" + r.name + "\".");
            for (const index_desc& o : child_rel->indexes)
                if (o.parent == id)
                    return refuse("Another index is already attached for partition \"" + child_rel->name + "\".");
            if (!same_index(r, *x, *child_rel, *y))
                return refuse("The index definitions do not match.");
            const auto holds = [](const relation_desc& t, oid ix) {
                return std::any_of(t.constraints.begin(), t.constraints.end(), [&](const constraint_desc& k) { return k.index == ix; });
            };
            if (holds(r, id) && !holds(*child_rel, y->id))
                return refuse("The index \"" + x->name + "\" belongs to a constraint in table \"" + r.name +
                              "\" but no constraint exists for index \"" + y->name + "\".");
            relation_desc cr = *child_rel;
            for (index_desc& i : cr.indexes)
                if (i.id == y->id)
                    i.parent = id;
            put(cr);
            // Valid once every partition holds a valid index attached to it, as validatePartitionedIndex.
            bool all = true;
            for (const relation_desc* p : m_cur->partitions(r.id))
                all = all && std::any_of(p->indexes.begin(), p->indexes.end(),
                                         [&](const index_desc& i) { return i.parent == id && i.valid; });
            for (index_desc& i : r.indexes)
                if (i.id == id)
                    i.valid = all;
            break;
        }
        default: return fail("0A000", "this form of ALTER INDEX is not supported yet");
        }
    }
    put(r);
    m_out.view = m_cur;
    return true;
}

bool ddl::alter_table(const ast::alter_table_statement& s)
{
    const relation_desc* index_owner = nullptr;
    if (s.obj == ast::alter_table_statement::object::index && index_named(s.name, index_owner))
        return alter_index(s);
    const bool of_type = s.obj == ast::alter_table_statement::object::type;
    m_out.tag = s.obj == ast::alter_table_statement::object::index      ? "ALTER INDEX"
                : s.obj == ast::alter_table_statement::object::view     ? "ALTER VIEW"
                : s.obj == ast::alter_table_statement::object::materialized_view ? "ALTER MATERIALIZED VIEW"
                : s.obj == ast::alter_table_statement::object::sequence ? "ALTER SEQUENCE"
                : of_type                                               ? "ALTER TYPE"
                                                                        : "ALTER TABLE";
    const relation_desc* t = lookup(s.name, s.if_exists, "relation");
    if (!t)
    {
        if (!m_err.sqlstate.empty())
            return false;
        notice("relation \"" + s.name.last() + "\" does not exist, skipping");
        m_out.view = m_cur;
        return true;
    }
    // A composite type's columns change through ALTER TYPE alone, and ALTER TYPE changes no other relation's.
    if (of_type != (t->k == relation_desc::kind::composite))
    {
        fail("42809", "\"" + t->name + (of_type ? "\" is not a composite type" : "\" is a composite type"));
        if (!of_type)
            m_err.hint = "Use ALTER TYPE instead.";
        return false;
    }
    if (!owner(*t))
        return false;
    // CheckAlterTableIsSafe: the table, and what a dropped foreign key references.
    if (!not_in_use(*t, "ALTER TABLE"))
        return false;
    for (const ast::alter_table_cmd& c : s.cmds)
        if (c.t == ast::alter_table_cmd::type::drop_constraint)
            for (const constraint_desc& k : t->constraints)
                if (k.name == c.name && k.k == constraint_desc::kind::foreign)
                    if (const relation_desc* ref = m_cur->relation(k.ref_relation); ref && !not_in_use(*ref, "ALTER TABLE"))
                        return false;
    // find_composite_type_dependencies: a column of another relation holding this one's rows keeps its shape.
    for (const ast::alter_table_cmd& c : s.cmds)
    {
        using T = ast::alter_table_cmd::type;
        // An added column that reads NULL in the rows there are changes no stored value of the type.
        const auto rewrites = [&] {
            for (const ast::constraint& k : c.column.constraints)
                if (k.t == ast::constraint::type::not_null || k.t == ast::constraint::type::identity ||
                    k.t == ast::constraint::type::generated ||
                    (k.t == ast::constraint::type::default_ && k.e &&
                     !(k.e->kind == ast::expr_kind::constant &&
                       static_cast<const ast::constant&>(*k.e).t == ast::constant::type::null)))
                    return true;
            return false;
        };
        // A stored record keeps its fields by attribute number: a column dropped or added NULL changes none.
        if (!(c.t == T::add_column && rewrites()) && c.t != T::alter_type)
            continue;
        const relation_desc* u = nullptr;
        const column_desc* uc = nullptr;
        if (stored_user(row_type_of(*t), row_array_of(*t), u, uc))
            return fail("0A000", of_type ? "cannot alter type \"" + t->name + "\" because column \"" + u->name + "." +
                                               uc->name + "\" uses it"
                                         : "cannot alter table \"" + t->name + "\" because column \"" + u->name + "." +
                                               uc->name + "\" uses its row type");
    }
    return alter_relation(s, *t, false);
}

// The ALTER TABLE commands Postgres runs on a partitioned table's partitions as well (ATSimpleRecursion and its kin).
static bool recurses(const ast::alter_table_cmd& c)
{
    using T = ast::alter_table_cmd::type;
    switch (c.t)
    {
    case T::add_column:
    case T::drop_column:
    case T::alter_type:
    case T::set_default:
    case T::drop_default:
    case T::set_not_null:
    case T::drop_not_null:
    case T::drop_constraint:
    case T::rename_column:
    case T::set_statistics:
    case T::set_storage:
    case T::set_compression: return true;
    case T::add_constraint:
        return c.con.t == ast::constraint::type::check || c.con.t == ast::constraint::type::not_null ||
               c.con.t == ast::constraint::type::primary_key || c.con.t == ast::constraint::type::unique;
    default: return false;
    }
}

bool ddl::alter_relation(const ast::alter_table_statement& s, const relation_desc& self, bool child)
{
    const relation_desc* t = &self;
    // A partition's columns are its table's: they change there, for every partition at once.
    if (!child && t->partition_of)
        for (const ast::alter_table_cmd& c : s.cmds)
        {
            using T = ast::alter_table_cmd::type;
            if (c.t == T::add_column)
                return fail("42P16", "cannot add column to a partition");
            if (c.t == T::drop_column && t->column(c.name))
                return fail("42P16", "cannot drop inherited column \"" + c.name + "\"");
            if (c.t == T::alter_type && t->column(c.name))
                return fail("42P16", "cannot alter inherited column \"" + c.name + "\"");
            if (c.t == T::rename_column && t->column(c.name))
                return fail("42P16", "cannot rename inherited column \"" + c.name + "\"");
            if (c.t == T::drop_not_null)
                if (const relation_desc* up = m_cur->relation(t->partition_of))
                    if (const column_desc* pc = up->column(c.name); pc && pc->not_null)
                        return fail("42P16", "column \"" + c.name + "\" is marked NOT NULL in parent table");
        }
    // A key added with ONLY is the partitioned table's alone, its partitions' indexes attached to it after (pg_dump).
    if (t->k == relation_desc::kind::partitioned)
        for (const ast::alter_table_cmd& c : s.cmds)
        {
            // A foreign key's partitions take it as clones (sync_fk_clones), which ONLY would leave them without.
            if (c.t == ast::alter_table_cmd::type::add_constraint && c.con.t == ast::constraint::type::foreign_key)
            {
                if (s.only)
                    return fail("42809", "cannot use ONLY for foreign key on partitioned table \"" + t->name +
                                             "\" referencing relation \"" + c.con.ref_table.last() + "\"");
            }
            else if (c.t == ast::alter_table_cmd::type::add_constraint && !c.con.using_index.empty() &&
                     (c.con.t == ast::constraint::type::primary_key || c.con.t == ast::constraint::type::unique))
                return fail("0A000", "ALTER TABLE / ADD CONSTRAINT USING INDEX is not supported on partitioned tables");
            else if (c.t == ast::alter_table_cmd::type::add_constraint && !recurses(c) && !s.only &&
                     !m_cur->partitions(t->id).empty())
                return fail("0A000", "an exclusion constraint added to a partitioned table with partitions is not "
                                     "supported yet");
        }
    relation_desc r = *t;
    const auto column = [&](const std::string& name, bool if_exists, column_desc*& out) {
        out = nullptr;
        for (column_desc& c : r.columns)
            if (!c.dropped && c.name == name)
                out = &c;
        for (column_desc& c : r.columns)
            if (!out && m_cx.mysql && !c.dropped && fold_equal(c.name, name))
                out = &c;
        if (!out && !if_exists)
            return fail("42703", "column \"" + name + "\" of relation \"" + r.name + "\" does not exist");
        return true;
    };
    for (const ast::alter_table_cmd& c : s.cmds)
    {
        using T = ast::alter_table_cmd::type;
        column_desc* col = nullptr;
        if (child && !recurses(c))
            continue;
        switch (c.t)
        {
        case T::attach_partition:
            if (!attach_partition(r, c))
                return false;
            break;
        case T::detach_partition:
            if (!detach_partition(r, c))
                return false;
            break;
        case T::add_column:
        {
            if (c.if_not_exists && r.column(c.column.name, m_cx.mysql))
            {
                notice("column \"" + c.column.name + "\" of relation \"" + r.name + "\" already exists, skipping");
                break;
            }
            std::vector<ast::constraint> more;
            const bool ok = add_column(r, c.column, more, true);
            bool ok2 = ok;
            for (const ast::constraint& k : more)
                if (ok2)
                    ok2 = add_constraint(r, k, true);
            for (auto& k : more)
            {
                ast::expr* given_back = k.e.release();
                (void)given_back;
            }
            if (!ok || !ok2)
                return false;
            break;
        }
        case T::drop_column:
        {
            if (!column(c.name, c.if_exists, col))
                return false;
            if (!col)
            {
                notice("column \"" + c.name + "\" of relation \"" + r.name + "\" does not exist, skipping");
                break;
            }
            const int16_t at = col->attnum;
            if (keys_on(r, at))
                return fail("42P16", "cannot drop column \"" + c.name + "\" because it is part of the partition key of "
                                     "relation \"" + r.name + "\"");
            // A policy that reads the column goes with it under CASCADE, else the column stays.
            for (std::string uses; policies_on_column(r, at, nullptr, uses) && !uses.empty(); uses.clear())
            {
                if (!c.cascade)
                {
                    fail("2BP01", "cannot drop column " + c.name + " of table " + r.name +
                                      " because other objects depend on it");
                    m_err.detail = "policy " + uses + " on table " + r.name + " depends on column " + c.name +
                                   " of table " + r.name;
                    m_err.hint = "Use DROP ... CASCADE to drop the dependent objects too.";
                    return false;
                }
                notice("drop cascades to policy " + uses + " on table " + r.name);
                std::erase_if(r.policies, [&](const policy_desc& p) { return p.name == uses; });
            }
            if (const index_desc* pk = r.primary();
                pk && std::find(pk->columns.begin(), pk->columns.end(), at) != pk->columns.end() && !drop_primary_key(r))
                return false;
            // Indexes and constraints over it go with it, as Postgres' automatic dependencies.
            for (const index_desc& x : r.indexes)
                if (std::find(x.columns.begin(), x.columns.end(), at) != x.columns.end())
                    m_out.dropped.push_back(x.tree);
            std::set<oid> idx_gone;
            for (const index_desc& x : r.indexes)
                if (std::find(x.columns.begin(), x.columns.end(), at) != x.columns.end())
                    idx_gone.insert(x.id);
            std::erase_if(r.indexes, [&](const index_desc& x) { return idx_gone.count(x.id) > 0; });
            std::erase_if(r.constraints, [&](const constraint_desc& k) {
                return idx_gone.count(k.index) || std::find(k.columns.begin(), k.columns.end(), at) != k.columns.end();
            });
            col->dropped = true;
            col->name = "........pg.dropped." + std::to_string(at) + "........";
            col->not_null = false;
            col->default_sql.reset();
            break;
        }
        case T::alter_type:
        {
            if (!column(c.name, false, col))
                return false;
            if (keys_on(r, col->attnum))
                return fail("42P16", "cannot alter column \"" + c.name + "\" because it is part of the partition key of "
                                     "relation \"" + r.name + "\"");
            type_ref to;
            bool serial = false;
            type_oid st = 0;
            oid dom = 0;
            if (!column_type(c.new_type, to, serial, st, &dom) || serial)
                return serial ? fail("42704", "type \"serial\" does not exist") : false;
            col->domain = dom;
            // The collation given, or the new type's default.
            oid collation = 0;
            if (!c.collation.parts.empty() && !column_collation(c.collation, to, collation))
                return false;
            col->collation = collation;
            // In place when the stored bytes already satisfy the new type: the same type with a wider or no typmod, or
            // text and varchar to each other without a limit to check, and no index ordered by the old type.
            const bool texty = [](type_oid x) { return x == types::text || x == types::varchar; }(col->type.oid) &&
                               (to.oid == types::text || to.oid == types::varchar);
            const bool wider = col->type.oid == to.oid &&
                               (to.typmod < 0 || (col->type.typmod >= 0 && to.typmod >= col->type.typmod &&
                                                  to.oid != types::numeric));
            const bool keyed = std::any_of(r.indexes.begin(), r.indexes.end(), [&](const index_desc& x) {
                return std::find(x.columns.begin(), x.columns.end(), col->attnum) != x.columns.end();
            });
            // A composite type has no rows to convert.
            const bool in_place =
                r.k == relation_desc::kind::composite ||
                (!c.e && !(keyed && col->type.oid != to.oid) &&
                (wider || (texty && (to.typmod < 0 || to.oid == types::varchar) && col->type.typmod < 0 && to.typmod < 0) ||
                 (texty && col->type.oid == types::varchar && to.oid == types::text)));
            if (!in_place)
            {
                if (!c.e && col->type.oid != to.oid)
                {
                    const cast_info* how = find_cast(col->type.oid, to.oid);
                    if (!how || how->context == cast_context::explicit_)
                        return fail("42804", "column \"" + col->name + "\" cannot be cast automatically to type " +
                                                 format_type(to.oid, -1) + "\nHINT:  You might need to specify \"USING " +
                                                 col->name + "::" + format_type(to.oid, to.typmod) + "\".");
                }
                if (!convert_column(r, *col, c))
                    return false;
            }
            col->type = to;
            if (col->default_sql && !check_default(r, *col, *col->default_sql, nullptr))
                return false;
            break;
        }
        case T::set_default:
            if (!column(c.name, false, col))
                return false;
            if (col->ident != column_desc::identity::none)
                return fail("42601", "column \"" + col->name + "\" of relation \"" + r.name + "\" is an identity column");
            col->default_sql = default_text(*c.e, col->type, *m_cur);
            if (!check_default(r, *col, *col->default_sql, c.e.get()))
                return false;
            break;
        case T::drop_default:
            if (!column(c.name, false, col))
                return false;
            col->default_sql.reset();
            break;
        case T::set_on_update:
            if (!column(c.name, false, col) || !on_update(r, *col, *c.e, c.e->loc))
                return false;
            break;
        case T::drop_on_update:
            if (!column(c.name, false, col))
                return false;
            col->on_update_sql.reset();
            break;
        case T::set_not_null:
            if (!column(c.name, false, col))
                return false;
            if (!col->not_null)
                m_out.validations.push_back({nullptr, ddl_effect::validation::kind::not_null, col->name});
            col->not_null = true;
            break;
        case T::drop_not_null:
        {
            if (!column(c.name, false, col))
                return false;
            if (const index_desc* pk = r.primary();
                pk && std::find(pk->columns.begin(), pk->columns.end(), col->attnum) != pk->columns.end())
                return fail("42P16", "column \"" + col->name + "\" is in a primary key");
            if (col->ident != column_desc::identity::none)
                return fail("42P16", "column \"" + col->name + "\" of relation \"" + r.name + "\" is an identity column");
            col->not_null = false;
            break;
        }
        case T::add_identity:
        {
            if (!column(c.name, false, col))
                return false;
            if (col->ident != column_desc::identity::none)
                return fail("42P17", "column \"" + col->name + "\" of relation \"" + r.name +
                                         "\" is already an identity column");
            if (col->default_sql)
                return fail("42P17", "column \"" + col->name + "\" of relation \"" + r.name + "\" already has a default value");
            col->ident = c.always ? column_desc::identity::always : column_desc::identity::by_default;
            col->not_null = true;
            const int16_t at = col->attnum;
            if (!owned_sequence(r, *col, &c.identity))
                return false;
            for (column_desc& x : r.columns)
                if (x.attnum == at)
                    col = &x;
            break;
        }
        case T::set_identity:
        {
            if (!column(c.name, false, col))
                return false;
            if (col->ident == column_desc::identity::none)
                return fail("55000", "column \"" + col->name + "\" of relation \"" + r.name + "\" is not an identity column");
            // SET GENERATED is the column's; the other options are ALTER SEQUENCE's of the sequence it owns.
            ast::sequence_options rest;
            for (const ast::option& o : c.identity.items)
                if (o.name == "generated")
                    col->ident = o.value == "always" ? column_desc::identity::always : column_desc::identity::by_default;
                else
                    rest.items.push_back(o);
            if (rest.items.empty())
                break;
            const relation_desc* seq = nullptr;
            for (const auto& q : m_cur->relations())
                if (q->k == relation_desc::kind::sequence && q->sequence && q->sequence->owned_by_relation == r.id &&
                    q->sequence->owned_by_column == col->attnum)
                    seq = q.get();
            if (!seq)
                return fail("XX000", "no sequence found for the identity column \"" + col->name + "\"");
            relation_desc sq = *seq;
            const int64_t increment = sq.sequence->increment;
            std::optional<int64_t> restart;
            if (!sequence_from(rest, *sq.sequence, true, &restart))
                return false;
            if (restart)
                m_out.sequence_sets.emplace_back(sq.sequence->state, *restart);
            else
                m_out.sequence_rebases.push_back({*sq.sequence, sq.name, increment});
            put(sq);
            break;
        }
        case T::drop_identity:
            if (!column(c.name, false, col))
                return false;
            if (col->ident == column_desc::identity::none)
            {
                if (c.if_exists)
                    break;
                return fail("42704", "column \"" + col->name + "\" of relation \"" + r.name + "\" is not an identity column");
            }
            col->ident = column_desc::identity::none;
            col->default_sql.reset();
            for (const auto& q : m_cur->relations())
                if (q->k == relation_desc::kind::sequence && q->sequence && q->sequence->owned_by_relation == r.id &&
                    q->sequence->owned_by_column == col->attnum)
                {
                    m_out.dropped.push_back(q->tree);
                    std::vector<catalog_change> ch;
                    catalog::drop_relation(*q, ch);
                    apply(std::move(ch));
                    break;
                }
            break;
        case T::add_constraint:
        {
            const bool key = c.con.t == ast::constraint::type::primary_key || c.con.t == ast::constraint::type::unique;
            const relation_desc* up = child && key ? m_cur->relation(r.partition_of) : nullptr;
            const constraint_desc* made = up && !up->constraints.empty() ? &up->constraints.back() : nullptr;
            if (made)
            {
                // DefineIndex on a partition: a key of its own like its table's new one is attached, else one is made
                // under the partition's own name.
                relation_desc probe = r;
                link_indexes(probe, *up);
                const bool own = std::any_of(probe.indexes.begin(), probe.indexes.end(), [&](const index_desc& y) {
                    return y.parent == made->index &&
                           std::any_of(r.constraints.begin(), r.constraints.end(), [&](const constraint_desc& k) { return k.index == y.id; });
                });
                if (own)
                {
                    r = std::move(probe);
                    break;
                }
                else
                {
                    ast::constraint y;
                    y.t = c.con.t;
                    y.loc = c.con.loc;
                    y.columns = c.con.columns;
                    y.include = c.con.include;
                    y.nulls_not_distinct = c.con.nulls_not_distinct;
                    y.deferrable = c.con.deferrable;
                    y.initially_deferred = c.con.initially_deferred;
                    if (!add_constraint(r, y, true))
                        return false;
                    link_indexes(r, *up);
                }
            }
            else if (!add_constraint(r, c.con, true))
                return false;
            if (r.k == relation_desc::kind::partitioned && key)
            {
                if (!unique_covers_key(r))
                    return false;
                // With ONLY, invalid until each partition's index is attached to it, as an index made ON ONLY.
                const oid idx = r.constraints.back().index;
                for (index_desc& x : r.indexes)
                    if (x.id == idx)
                        x.valid = !s.only || m_cur->partitions(r.id).empty();
            }
            break;
        }
        case T::drop_constraint:
        {
            auto it = std::find_if(r.constraints.begin(), r.constraints.end(),
                                   [&](const constraint_desc& k) { return k.name == c.name; });
            if (child)
            {
                // A partition's key attached to the one its table drops goes with it, whatever its name.
                const auto attached = std::find_if(r.constraints.begin(), r.constraints.end(), [&](const constraint_desc& k) {
                    return (k.k == constraint_desc::kind::primary || k.k == constraint_desc::kind::unique) &&
                           std::any_of(r.indexes.begin(), r.indexes.end(), [&](const index_desc& x) {
                               return x.id == k.index && x.parent && m_dropped_indexes.count(x.parent);
                           });
                });
                // Its clones of a foreign key go with the key (sync_fk_clones), and are named on their own; a
                // constraint of its own that shares the name of one of another kind stays.
                if (attached != r.constraints.end())
                    it = attached;
                else if (it == r.constraints.end() || it->k == constraint_desc::kind::foreign ||
                         it->k == constraint_desc::kind::primary || it->k == constraint_desc::kind::unique ||
                         !m_dropped_kinds.count({c.name, it->k}))
                    break;
            }
            if (it == r.constraints.end())
            {
                if (c.if_exists)
                {
                    notice("constraint \"" + c.name + "\" of relation \"" + r.name + "\" does not exist, skipping");
                    break;
                }
                return fail("42704", "constraint \"" + c.name + "\" of relation \"" + r.name + "\" does not exist");
            }
            if (!child)
                m_dropped_kinds.insert({c.name, it->k});
            if (it->k == constraint_desc::kind::primary || it->k == constraint_desc::kind::unique ||
                it->k == constraint_desc::kind::exclusion)
                m_dropped_indexes.insert(it->index);
            const std::string dropped = it->name;
            if (it->k == constraint_desc::kind::foreign && it->parent)
                return fail("42P16", "cannot drop inherited constraint \"" + c.name + "\" of relation \"" + r.name + "\"");
            if (it->k == constraint_desc::kind::primary)
            {
                if (!drop_primary_key(r))
                    return false;
                break;
            }
            if (it->k == constraint_desc::kind::not_null && !it->columns.empty())
            {
                // Dropping it is ALTER COLUMN DROP NOT NULL, refused for a key's or an identity's column.
                column_desc& nc = r.columns[static_cast<size_t>(it->columns[0] - 1)];
                if (const index_desc* pk = r.primary();
                    pk && std::find(pk->columns.begin(), pk->columns.end(), nc.attnum) != pk->columns.end())
                    return fail("42P16", "column \"" + nc.name + "\" is in a primary key");
                if (nc.ident != column_desc::identity::none)
                    return fail("42P16", "column \"" + nc.name + "\" of relation \"" + r.name + "\" is an identity column");
                nc.not_null = false;
            }
            if (it->k == constraint_desc::kind::unique)
            {
                // A unique key another table's foreign key references needs CASCADE, which drops that key too.
                for (const relation_desc* child : m_cur->referencing(r.id))
                    for (const constraint_desc& fk : child->constraints)
                        if (fk.k == constraint_desc::kind::foreign && fk.ref_relation == r.id &&
                            std::is_permutation(fk.ref_columns.begin(), fk.ref_columns.end(), it->columns.begin(),
                                                it->columns.end()))
                        {
                            if (!c.cascade)
                            {
                                fail("2BP01", "cannot drop constraint " + it->name + " on table " + r.name +
                                                  " because other objects depend on it");
                                m_err.detail = "constraint " + fk.name + " on table " + child->name +
                                               " depends on index " + it->name;
                                m_err.hint = "Use DROP ... CASCADE to drop the dependent objects too.";
                                return false;
                            }
                            relation_desc ch = *child;
                            std::erase_if(ch.constraints, [&](const constraint_desc& x) { return x.name == fk.name; });
                            put(ch);
                        }
                const oid idx = it->index;
                for (const index_desc& x : r.indexes)
                    if (x.id == idx)
                        m_out.dropped.push_back(x.tree);
                std::erase_if(r.indexes, [&](const index_desc& x) { return x.id == idx; });
            }
            if (it->k == constraint_desc::kind::exclusion)
            {
                const oid idx = it->index;
                for (const index_desc& x : r.indexes)
                    if (x.id == idx)
                        m_out.dropped.push_back(x.tree);
                std::erase_if(r.indexes, [&](const index_desc& x) { return x.id == idx; });
            }
            std::erase_if(r.constraints, [&](const constraint_desc& k) { return k.name == dropped; });
            break;
        }
        case T::alter_constraint:
        {
            // ATExecAlterConstraint: deferrability for a foreign key, enforcement for one and a CHECK, inheritance for
            // a not-null.
            const auto it = std::find_if(r.constraints.begin(), r.constraints.end(),
                                         [&](const constraint_desc& k) { return k.name == c.name; });
            if (it == r.constraints.end())
                return fail("42704", "constraint \"" + c.name + "\" of relation \"" + r.name + "\" does not exist");
            const bool fk = it->k == constraint_desc::kind::foreign;
            if ((c.attrs & ast::alter_table_cmd::enforceability) && !fk && it->k != constraint_desc::kind::check)
            {
                fail("42809", "cannot alter enforceability of constraint \"" + c.name + "\" of relation \"" + r.name +
                                  "\"");
                m_err.hint = "Only foreign key and check constraints can change enforceability.";
                return false;
            }
            if ((c.attrs & ast::alter_table_cmd::deferrability) && !fk)
                return fail("42809", "constraint \"" + c.name + "\" of relation \"" + r.name +
                                         "\" is not a foreign key constraint");
            if (c.attrs & ast::alter_table_cmd::inheritability)
            {
                if (it->k != constraint_desc::kind::not_null)
                    return fail("42809", "constraint \"" + c.name + "\" of relation \"" + r.name +
                                             "\" is not a not-null constraint");
                // Without inheritance a table's not-null has no child to reach.
                break;
            }
            if (c.attrs & ast::alter_table_cmd::deferrability)
            {
                it->deferrable = c.con.deferrable;
                it->initially_deferred = c.con.initially_deferred;
            }
            if ((c.attrs & ast::alter_table_cmd::enforceability) && it->enforced == c.con.not_enforced)
            {
                it->enforced = !c.con.not_enforced;
                it->validated = it->enforced;
                if (it->enforced)
                    m_out.validations.push_back({nullptr,
                                                 fk ? ddl_effect::validation::kind::foreign
                                                    : ddl_effect::validation::kind::check,
                                                 it->name});
            }
            break;
        }
        case T::validate_constraint:
        {
            const auto it = std::find_if(r.constraints.begin(), r.constraints.end(),
                                         [&](const constraint_desc& k) { return k.name == c.name; });
            if (it == r.constraints.end())
                return fail("42704", "constraint \"" + c.name + "\" of relation \"" + r.name + "\" does not exist");
            if (!it->enforced)
                return fail("55000", "cannot validate NOT ENFORCED constraint");
            if (!it->validated && it->k == constraint_desc::kind::not_null && !it->columns.empty())
                m_out.validations.push_back({nullptr, ddl_effect::validation::kind::not_null,
                                             r.columns[static_cast<size_t>(it->columns[0] - 1)].name});
            else if (!it->validated)
                m_out.validations.push_back({nullptr,
                                             it->k == constraint_desc::kind::foreign ? ddl_effect::validation::kind::foreign
                                                                                     : ddl_effect::validation::kind::check,
                                             it->name});
            it->validated = true;
            break;
        }
        case T::rename_column:
            if (!column(c.name, false, col))
                return false;
            if (r.column(c.new_name, m_cx.mysql))
                return fail("42701", "column \"" + c.new_name + "\" of relation \"" + r.name + "\" already exists");
            rename_in_views(r.id, col->attnum, c.new_name);
            if (std::string unused; !policies_on_column(r, col->attnum, &c.new_name, unused))
                return false;
            rename_in_partition_key(r, col->attnum, c.new_name);
            col->name = c.new_name;
            break;
        case T::rename_constraint:
        {
            const auto it = std::find_if(r.constraints.begin(), r.constraints.end(),
                                         [&](const constraint_desc& k) { return k.name == c.name; });
            if (it == r.constraints.end())
                return fail("42704", "constraint \"" + c.name + "\" for table \"" + r.name + "\" does not exist");
            for (index_desc& x : r.indexes)
                if (x.id == it->index)
                    x.name = c.new_name;
            it->name = c.new_name;
            break;
        }
        case T::rename_table:
            if (name_taken(r.schema, c.new_name))
                return fail("42P07", "relation \"" + c.new_name + "\" already exists");
            rename_in_views(r.id, 0, c.new_name);
            if (r.k == relation_desc::kind::sequence)
            {
                const relation_desc before = r;
                r.name = c.new_name;
                follow_sequence(before, r);
            }
            r.name = c.new_name;
            break;
        case T::set_schema:
        {
            const schema_desc* sc = m_cur->schema(c.name);
            if (!sc)
                return fail("3F000", "schema \"" + c.name + "\" does not exist");
            if (m_cur->relation(sc->id, r.name))
                return fail("42P07", "relation \"" + r.name + "\" already exists in schema \"" + sc->name + "\"");
            if (r.k == relation_desc::kind::sequence && r.sequence && r.sequence->owned_by_relation)
            {
                const relation_desc* by = m_cur->relation(r.sequence->owned_by_relation);
                return fail("0A000", "cannot move an owned sequence into another schema\nDETAIL:  Sequence \"" + r.name +
                                         "\" is linked to table \"" + (by ? by->name : std::string("?")) + "\".");
            }
            rename_in_views(r.id, 0, r.name, sc->id);
            if (r.k == relation_desc::kind::sequence)
            {
                const relation_desc before = r;
                r.schema = sc->id;
                follow_sequence(before, r);
            }
            r.schema = sc->id;
            break;
        }
        case T::owner_to:
            if (!owner_to(*t, c.owner, r))
                return false;
            break;
        case T::enable_trigger:
        case T::disable_trigger:
        {
            // A trigger by its name, USER's are the table's own, ALL theirs and the foreign keys'.
            const char state = c.t == T::disable_trigger            ? 'D'
                               : c.text.find("replica") == 0        ? 'R'
                               : c.text.find("always") == 0         ? 'A'
                                                                    : 'O';
            if (!c.name.empty())
            {
                bool found = false;
                for (trigger_desc& t : r.triggers)
                    if (t.name == c.name)
                    {
                        t.enabled = state;
                        found = true;
                    }
                if (!found)
                    return fail("42704", "trigger \"" + c.name + "\" for table \"" + r.name + "\" does not exist");
                break;
            }
            for (trigger_desc& t : r.triggers)
                t.enabled = state;
            if (c.text.find("all") == std::string::npos)
                break;
            bool has_fk = false;
            for (const constraint_desc& k : r.constraints)
                has_fk |= k.k == constraint_desc::kind::foreign;
            for (const auto& other : m_cur->relations())
                for (const constraint_desc& k : other->constraints)
                    has_fk |= k.k == constraint_desc::kind::foreign && k.ref_relation == r.id;
            if (has_fk && !m_cx.superuser)
                return fail("42501", "permission denied: the foreign key triggers of \"" + r.name + "\" are system triggers");
            r.triggers_disabled = c.t == T::disable_trigger;
            break;
        }
        // What a change's before holds in the change feed: the key, the whole row, nothing, or an index's columns.
        case T::replica_identity:
        {
            std::string how = c.text;
            std::transform(how.begin(), how.end(), how.begin(), [](unsigned char ch) { return std::tolower(ch); });
            r.replica_identity = how == "full" ? 'f' : how == "nothing" ? 'n' : how == "default" ? 'd' : 'i';
            r.replica_index = 0;
            if (r.replica_identity != 'i')
                break;
            const index_desc* x = nullptr;
            for (const index_desc& i : r.indexes)
                if (i.name == c.name)
                    x = &i;
            if (!x)
                return fail("42704", "index \"" + c.name + "\" for table \"" + r.name + "\" does not exist");
            const std::string q = "\"" + x->name + "\"";
            if (!x->unique)
                return fail("42809", "cannot use non-unique index " + q + " as replica identity");
            for (const constraint_desc& k : r.constraints)
                if (k.index == x->id && k.deferrable)
                    return fail("42809", "cannot use non-immediate index " + q + " as replica identity");
            if (std::find(x->columns.begin(), x->columns.end(), int16_t{0}) != x->columns.end())
                return fail("0A000", "cannot use expression index " + q + " as replica identity");
            if (x->where_sql)
                return fail("0A000", "cannot use partial index " + q + " as replica identity");
            if (!x->valid)
                return fail("42809", "cannot use invalid index " + q + " as replica identity");
            for (const int16_t a : x->columns)
                if (!x->primary && !r.columns[static_cast<size_t>(a - 1)].not_null)
                    return fail("42809", "index " + q + " cannot be used as replica identity because column \"" +
                                             r.columns[static_cast<size_t>(a - 1)].name + "\" is nullable");
            r.replica_index = x->id;
            break;
        }
        case T::row_security:
            if (c.text == "enable" || c.text == "disable")
                r.row_security = c.text == "enable";
            else
                r.force_row_security = c.text == "force";
            break;
        // What only tunes how Postgres stores or plans the table: accepted, as pg_dump and ORMs write them.
        case T::set_compression:
            if (!column(c.name, false, col) || !compression_of(c.text, col->type, col->compression, {}))
                return false;
            break;
        case T::set_statistics:
        case T::set_storage:
            if (!column(c.name, false, col))
                return false;
            break;
        case T::cluster_on:
            if (!cluster_index_of(r, c.name, r.cluster_index))
                return false;
            break;
        case T::set_without_cluster:
            r.cluster_index = 0;
            break;
        case T::set_options:
        case T::reset_options:
        case T::set_without_oids:
        case T::set_logged:
        case T::set_unlogged:
        case T::set_tablespace:
            break;
        default:
            return fail("0A000", "this ALTER TABLE command is not supported yet");
        }
    }
    put(r);
    // The constraints and indexes the commands left to check and fill name this table as it is now.
    const auto now = shared(r);
    for (auto& v : m_out.validations)
        if (!v.table)
            v.table = now;
    for (auto& f : m_out.fills)
        if (!f.table)
            f.table = now;
    for (auto& w : m_out.rewrites)
        if (!w.table)
            w.table = now;
    for (auto& cv : m_out.conversions)
        if (!cv.table)
        {
            cv.table = now;
            // The INSERT that moves the rows fills every index of the table as it is now.
            std::erase_if(m_out.fills, [&](const ddl_effect::fill& f) { return f.table == now; });
        }
    if (r.k == relation_desc::kind::partitioned)
    {
        // A partitioned table keeps no rows: what is filled, rewritten or converted is in its partitions.
        std::erase_if(m_out.fills, [&](const ddl_effect::fill& f) { return f.table == now; });
        std::erase_if(m_out.rewrites, [&](const auto& w) { return w.table == now; });
        std::erase_if(m_out.conversions, [&](const auto& cv) { return cv.table == now; });
        std::erase_if(m_out.column_fills, [&](const auto& f) { return f.relation == r.id; });
        if (!s.only)
        {
            std::vector<relation_desc> parts;
            for (const relation_desc* p : m_cur->partitions(r.id))
                parts.push_back(*p);
            for (const relation_desc& p : parts)
                if (!alter_relation(s, p, true))
                    return false;
        }
    }
    m_out.view = m_cur;
    return true;
}

bool ddl::attach_partition(relation_desc& parent, const ast::alter_table_cmd& c)
{
    if (parent.k != relation_desc::kind::partitioned)
        return fail("42809", "table \"" + parent.name + "\" is not partitioned");
    const relation_desc* t = lookup(c.target, false, "relation");
    if (!t)
        return false;
    if (t->k != relation_desc::kind::table && t->k != relation_desc::kind::partitioned)
        return fail("42809", "\"" + t->name + "\" is not a table");
    if (t->partition_of)
        return fail("42P17", "\"" + t->name + "\" is already a partition");
    if (t->id == parent.id)
        return fail("42P17", "circular inheritance not allowed");
    if (t->temporary != parent.temporary)
        return fail("42P17", std::string("cannot attach a ") + (t->temporary ? "temporary" : "permanent") +
                                 " relation as partition of " + (parent.temporary ? "temporary" : "permanent") +
                                 " relation \"" + parent.name + "\"");
    if (!owner(*t) || !not_in_use(*t, "ALTER TABLE"))
        return false;
    // MergeAttributesIntoExisting: the same columns by name and type, NOT NULL where the table's are, nothing more.
    for (const column_desc& tc : t->columns)
        if (!tc.dropped && !parent.column(tc.name))
        {
            fail("42804", "table \"" + t->name + "\" contains column \"" + tc.name + "\" not found in parent \"" +
                              parent.name + "\"");
            m_err.detail = "The new partition may contain only the columns present in parent.";
            return false;
        }
    for (const column_desc& pc : parent.columns)
    {
        if (pc.dropped)
            continue;
        const column_desc* tc = t->column(pc.name);
        if (!tc)
            return fail("42804", "child table is missing column \"" + pc.name + "\"");
        if (tc->type.oid != pc.type.oid || tc->type.typmod != pc.type.typmod)
            return fail("42804", "child table \"" + t->name + "\" has different type for column \"" + pc.name + "\"");
        if (tc->collation != pc.collation)
            return fail("42804", "child table \"" + t->name + "\" has different collation for column \"" + pc.name + "\"");
        if (pc.not_null && !tc->not_null)
            return fail("42804", "column \"" + pc.name + "\" in child table \"" + t->name + "\" must be marked NOT NULL");
    }
    for (const constraint_desc& k : parent.constraints)
        if (k.k == constraint_desc::kind::check &&
            std::none_of(t->constraints.begin(), t->constraints.end(),
                         [&](const constraint_desc& x) { return x.name == k.name && x.check_sql == k.check_sql; }))
            return fail("42804", "child table is missing constraint \"" + k.name + "\"");
    // The table's indexes must already hold the parent's: this engine does not build one while attaching.
    for (const index_desc& x : parent.indexes)
        if (std::none_of(t->indexes.begin(), t->indexes.end(), [&](const index_desc& y) {
                std::vector<std::string> a, b;
                for (const int16_t i : x.columns)
                    a.push_back(i > 0 ? parent.columns[static_cast<size_t>(i - 1)].name : std::string());
                for (const int16_t i : y.columns)
                    b.push_back(i > 0 ? t->columns[static_cast<size_t>(i - 1)].name : std::string());
                return a == b && x.unique == y.unique && x.exprs.empty() && y.exprs.empty();
            }))
            return fail("0A000", "ATTACH PARTITION of a table without an index like \"" + x.name +
                                     "\" of its parent is not supported yet: create the index first");
    relation_desc a = *t;
    if (!partition_bound_of(parent, c.bound, a.bound))
        return false;
    std::string code, message, detail;
    if (!bound_fits(*m_cur, parent, a.bound, a.id, a.name, m_cx.time_zone, code, message, detail))
    {
        fail(code, message, c.bound.loc);
        m_err.detail = detail;
        return false;
    }
    a.partition_of = parent.id;
    link_indexes(a, parent);
    inherit_identity(a, parent);
    // Its rows lie in its bound, and a default partition keeps none that now belong to it.
    ddl_effect::validation v;
    v.table = std::make_shared<relation_desc>(a);
    v.k = ddl_effect::validation::kind::rows;
    v.condition = "NOT (" + bound_condition(*m_cur, parent, a.bound, a.id) + ")";
    v.constraint = "partition constraint of relation \"" + a.name + "\" is violated by some row";
    m_out.validations.push_back(std::move(v));
    if (!default_keeps_none(parent, a.bound, a.id))
        return false;
    put(a);
    return true;
}

void ddl::place_leaf(relation_desc& r, const relation_desc& parent)
{
    const uint32_t n = m_env.part_slots();
    if (n <= 1 || r.k != relation_desc::kind::table || r.temporary)
        return;
    // A foreign key to or from the table, at any level, keeps its leaves at home, where the key is checked.
    std::vector<oid> line;
    for (const relation_desc* a = &parent; a; a = a->partition_of ? m_cur->relation(a->partition_of) : nullptr)
    {
        for (const constraint_desc& c : a->constraints)
            if (c.k == constraint_desc::kind::foreign)
                return;
        line.push_back(a->id);
    }
    for (const auto& x : m_cur->relations())
        for (const constraint_desc& c : x->constraints)
            if (c.k == constraint_desc::kind::foreign && std::find(line.begin(), line.end(), c.ref_relation) != line.end())
                return;
    uint32_t ordinal = 0;
    if (r.bound.k == partition_bound::kind::hash)
        ordinal = r.bound.remainder;
    else
        for (const auto& x : m_cur->relations())
            ordinal += x->partition_of == parent.id && x->id != r.id;
    const uint32_t home = m_env.home_slot(), slot = (home + ordinal) % n;
    r.place = slot == home ? 0 : slot + 1;
}

bool ddl::default_keeps_none(const relation_desc& parent, const partition_bound& b, oid self)
{
    if (b.k == partition_bound::kind::default_)
        return true;
    for (const relation_desc* d : m_cur->partitions(parent.id))
        if (d->id != self && d->bound.k == partition_bound::kind::default_)
        {
            ddl_effect::validation v;
            v.table = std::make_shared<relation_desc>(*d);
            v.k = ddl_effect::validation::kind::rows;
            v.condition = bound_condition(*m_cur, parent, b, self);
            v.constraint = "updated partition constraint for default partition \"" + d->name +
                           "\" would be violated by some row";
            m_out.validations.push_back(std::move(v));
        }
    return true;
}

bool ddl::detach_partition(relation_desc& parent, const ast::alter_table_cmd& c)
{
    if (parent.k != relation_desc::kind::partitioned)
        return fail("42809", "table \"" + parent.name + "\" is not partitioned");
    const relation_desc* t = lookup(c.target, false, "relation");
    if (!t)
        return false;
    if (t->partition_of != parent.id)
        return fail("42P01", "relation \"" + t->name + "\" is not a partition of relation \"" + parent.name + "\"");
    if (!not_in_use(*t, "ALTER TABLE"))
        return false;
    relation_desc d = *t;
    d.partition_of = 0;
    d.bound = {};
    drop_inherited_identity(d, parent);
    for (index_desc& x : d.indexes)
        x.parent = 0;
    // Its table's foreign keys stay as its own (sync_fk_clones drops what referenced it through its table).
    for (constraint_desc& k : d.constraints)
        if (k.k == constraint_desc::kind::foreign && k.parent &&
            std::any_of(parent.constraints.begin(), parent.constraints.end(), [&](const constraint_desc& x) { return x.id == k.parent; }))
            k.parent = 0;
    // RI_PartitionRemove_Check: no row references a key it takes away.
    const auto qualified = [&](const relation_desc& x) { return quote_identifier(schema_of(x.schema)) + "." + quote_identifier(x.name); };
    for (const relation_desc* holder : m_cur->referencing(t->id))
        for (const constraint_desc& k : holder->constraints)
        {
            if (k.k != constraint_desc::kind::foreign || k.ref_relation != t->id || !k.parent ||
                std::none_of(holder->constraints.begin(), holder->constraints.end(), [&](const constraint_desc& x) {
                    return x.id == k.parent && x.ref_relation == parent.id;
                }))
                continue;
            std::string keys, names, cond, notnull;
            for (size_t i = 0; i < k.columns.size(); ++i)
            {
                const std::string& a = holder->columns[static_cast<size_t>(k.columns[i] - 1)].name;
                const std::string& b = t->columns[static_cast<size_t>(k.ref_columns[i] - 1)].name;
                keys += (i ? ", c." : "c.") + quote_identifier(a) + "::text";
                names += (i ? ", " : "") + a;
                cond += (i ? " AND p." : "p.") + quote_identifier(b) + " = c." + quote_identifier(a);
                notnull += (i ? " AND c." : "c.") + quote_identifier(a) + " IS NOT NULL";
            }
            ddl_effect::validation v;
            v.table = shared(*holder);
            v.k = ddl_effect::validation::kind::referenced;
            v.condition = "SELECT " + keys + " FROM " + qualified(*holder) + " c WHERE " + notnull +
                          " AND EXISTS (SELECT 1 FROM " + qualified(*t) + " p WHERE " + cond + ") LIMIT 1";
            v.constraint = "removing partition \"" + t->name + "\" violates foreign key constraint \"" + k.name + "\"";
            v.names = names;
            m_out.validations.push_back(std::move(v));
        }
    put(d);
    return true;
}

void ddl::sync_fk_clones()
{
    using K = constraint_desc::kind;
    const auto partitioned = [&](oid id) {
        const relation_desc* r = m_cur->relation(id);
        return r && r->k == relation_desc::kind::partitioned;
    };
    bool any = false;
    for (const auto& r : m_cur->relations())
        for (const constraint_desc& c : r->constraints)
            any |= c.k == K::foreign && (c.parent || r->k == relation_desc::kind::partitioned || partitioned(c.ref_relation));
    if (!any)
        return;
    std::vector<oid> ids;
    for (const auto& r : m_cur->relations())
        ids.push_back(r->id);
    std::map<oid, relation_desc> work;
    const auto get = [&](oid id) -> const relation_desc* {
        const auto it = work.find(id);
        return it != work.end() ? &it->second : m_cur->relation(id);
    };
    const auto edit = [&](oid id) -> relation_desc& {
        auto it = work.find(id);
        if (it == work.end())
            it = work.emplace(id, *m_cur->relation(id)).first;
        return it->second;
    };
    // Columns by name from one table to another (a partition's attnums may differ from its table's).
    const auto map_cols = [](const relation_desc& from, const relation_desc& to, const std::vector<int16_t>& cols,
                             std::vector<int16_t>& out) {
        out.clear();
        for (const int16_t a : cols)
        {
            const column_desc* c = a > 0 && static_cast<size_t>(a) <= from.columns.size()
                                       ? to.column(from.columns[static_cast<size_t>(a - 1)].name)
                                       : nullptr;
            if (!c)
                return false;
            out.push_back(c->attnum);
        }
        return true;
    };
    // ChooseConstraintName(name, NULL, ""): name_1, name_2 ... free in the schema.
    const auto fresh_name = [&](oid schema, const std::string& base, const std::vector<std::string>& more) {
        for (int n = 1;; ++n)
        {
            const std::string name = object_name(base, "", std::to_string(n));
            bool used = std::find(more.begin(), more.end(), name) != more.end();
            for (const oid id : ids)
                if (const relation_desc* r = get(id); !used && r && r->schema == schema)
                    used = std::any_of(r->constraints.begin(), r->constraints.end(),
                                       [&](const constraint_desc& k) { return k.name == name; });
            if (!used)
                return name;
        }
    };
    std::vector<std::pair<oid, std::string>> validate;
    for (int round = 0; round < 64; ++round)
    {
        // Where each foreign key is.
        std::unordered_map<oid, std::pair<oid, const constraint_desc*>> where;
        for (const oid id : ids)
            if (const relation_desc* r = get(id))
                for (const constraint_desc& c : r->constraints)
                    if (c.k == K::foreign)
                        where.emplace(c.id, std::pair{id, &c});
        // A clone of a key of its own table: one for a partition of what that references.
        const auto referenced_clone = [&](oid rel, const constraint_desc& c) {
            const auto it = c.parent ? where.find(c.parent) : where.end();
            return it != where.end() && it->second.first == rel;
        };
        // What a clone of `p` (on `holder`) for `rel` is: p's key over rel's columns, or p's for partition `ref`.
        const auto clone_of = [&](const relation_desc& holder, const constraint_desc& p, const relation_desc& rel,
                                  oid ref, constraint_desc& out) {
            out.k = K::foreign;
            out.parent = p.id;
            out.on_delete = p.on_delete;
            out.on_update = p.on_update;
            out.match_full = p.match_full;
            out.deferrable = p.deferrable;
            out.initially_deferred = p.initially_deferred;
            out.enforced = p.enforced;
            out.validated = p.validated;
            out.ref_relation = ref;
            if (ref != p.ref_relation)
            {
                const relation_desc* from = get(p.ref_relation);
                const relation_desc* to = get(ref);
                out.columns = p.columns;
                out.set_columns = p.set_columns;
                return from && to && map_cols(*from, *to, p.ref_columns, out.ref_columns);
            }
            out.ref_columns = p.ref_columns;
            return map_cols(holder, rel, p.columns, out.columns) && map_cols(holder, rel, p.set_columns, out.set_columns);
        };
        // Clones whose key is gone or no longer reaches them go; the rest take their key's settings.
        std::vector<std::pair<oid, oid>> drop;
        std::vector<std::pair<oid, constraint_desc>> update;
        for (const oid id : ids)
        {
            const relation_desc* r = get(id);
            if (!r)
                continue;
            std::set<std::pair<oid, oid>> seen;
            for (const constraint_desc& c : r->constraints)
            {
                if (c.k != K::foreign || !c.parent)
                    continue;
                const auto it = where.find(c.parent);
                bool keep = it != where.end() && seen.emplace(c.parent, c.ref_relation).second;
                const relation_desc* holder = keep ? get(it->second.first) : nullptr;
                const constraint_desc* p = keep ? it->second.second : nullptr;
                if (keep && it->second.first == id)
                {
                    const relation_desc* ref = get(c.ref_relation);
                    keep = !(p->parent && !referenced_clone(id, *p)) && ref && ref->partition_of == p->ref_relation;
                }
                else if (keep)
                    keep = r->partition_of == holder->id && !referenced_clone(holder->id, *p) &&
                           c.ref_relation == p->ref_relation;
                constraint_desc want;
                if (keep && !clone_of(*holder, *p, *r, c.ref_relation, want))
                    keep = false;
                if (!keep)
                {
                    drop.emplace_back(id, c.id);
                    continue;
                }
                want.id = c.id;
                want.name = c.name;
                if (want.columns != c.columns || want.ref_columns != c.ref_columns || want.set_columns != c.set_columns ||
                    want.on_delete != c.on_delete || want.on_update != c.on_update || want.match_full != c.match_full ||
                    want.deferrable != c.deferrable || want.initially_deferred != c.initially_deferred ||
                    want.enforced != c.enforced || want.validated != c.validated)
                {
                    // A partition's rows meet a key once it is checked again.
                    if (r->k == relation_desc::kind::table && want.enforced && want.validated &&
                        !(c.enforced && c.validated) && it->second.first != id)
                        validate.emplace_back(id, c.name);
                    update.emplace_back(id, std::move(want));
                }
            }
        }
        if (!drop.empty() || !update.empty())
        {
            for (const auto& [rel, cid] : drop)
                std::erase_if(edit(rel).constraints, [&](const constraint_desc& k) { return k.id == cid; });
            for (auto& [rel, want] : update)
                for (constraint_desc& k : edit(rel).constraints)
                    if (k.id == want.id)
                        k = std::move(want);
            continue;
        }
        // The clones missing: a partition's of its table's keys (or a key of its own like it, which it takes for one),
        // and a key's for each partition of the partitioned table it references.
        std::vector<std::pair<oid, constraint_desc>> add;
        std::vector<std::pair<oid, std::pair<oid, oid>>> adopt;
        std::vector<std::string> named;
        // A key's clones for the partitions of what it references, each one's for its own partitions right after it,
        // as addFkRecurseReferenced numbers them.
        const std::function<void(const relation_desc&, const constraint_desc&, const std::string&)> below =
            [&](const relation_desc& r, const constraint_desc& p, const std::string& base) {
            for (const relation_desc* part : m_cur->partitions(p.ref_relation))
            {
                if (std::any_of(r.constraints.begin(), r.constraints.end(), [&](const constraint_desc& k) {
                        return k.k == K::foreign && k.parent == p.id && k.ref_relation == part->id;
                    }))
                    continue;
                constraint_desc want;
                if (!clone_of(r, p, r, part->id, want))
                    continue;
                want.id = m_env.new_oid();
                want.name = fresh_name(r.schema, base, named);
                named.push_back(want.name);
                add.emplace_back(r.id, want);
                if (part->k == relation_desc::kind::partitioned)
                    below(r, want, base);
            }
        };
        for (const oid id : ids)
        {
            const relation_desc* r = get(id);
            if (!r)
                continue;
            for (const constraint_desc& p : r->constraints)
            {
                if (p.k != K::foreign)
                    continue;
                const bool rc = referenced_clone(id, p);
                if (r->k == relation_desc::kind::partitioned && !rc)
                    for (const relation_desc* part : m_cur->partitions(id))
                    {
                        const relation_desc* q = get(part->id);
                        if (std::any_of(q->constraints.begin(), q->constraints.end(),
                                        [&](const constraint_desc& k) { return k.k == K::foreign && k.parent == p.id; }))
                            continue;
                        constraint_desc want;
                        if (!clone_of(*r, p, *q, p.ref_relation, want))
                            continue;
                        // tryAttachPartitionForeignKey: a key of the partition's own that is the same is taken.
                        const auto same = std::find_if(q->constraints.begin(), q->constraints.end(), [&](const constraint_desc& k) {
                            return k.k == K::foreign && !k.parent && k.ref_relation == want.ref_relation &&
                                   k.columns == want.columns && k.ref_columns == want.ref_columns &&
                                   k.on_delete == want.on_delete && k.on_update == want.on_update &&
                                   k.match_full == want.match_full && k.enforced == want.enforced;
                        });
                        if (same != q->constraints.end())
                        {
                            adopt.emplace_back(q->id, std::pair{same->id, p.id});
                            continue;
                        }
                        want.id = m_env.new_oid();
                        want.name = p.name;
                        if (std::any_of(q->constraints.begin(), q->constraints.end(),
                                        [&](const constraint_desc& k) { return k.name == p.name; }))
                            want.name = fresh_name(q->schema, p.name, named);
                        named.push_back(want.name);
                        if (q->k == relation_desc::kind::table && want.enforced && want.validated)
                            validate.emplace_back(q->id, want.name);
                        add.emplace_back(q->id, std::move(want));
                    }
                if ((!p.parent || rc) && partitioned(p.ref_relation))
                    below(*r, p, p.name);
            }
        }
        if (add.empty() && adopt.empty())
            break;
        for (auto& [rel, c] : add)
            edit(rel).constraints.push_back(std::move(c));
        for (const auto& [rel, pc] : adopt)
            for (constraint_desc& k : edit(rel).constraints)
                if (k.id == pc.first)
                    k.parent = pc.second;
    }
    for (auto& [id, r] : work)
        put(r);
    for (const auto& [id, name] : validate)
        if (const relation_desc* r = m_cur->relation(id))
            if (std::any_of(r->constraints.begin(), r->constraints.end(), [&](const constraint_desc& k) { return k.name == name; }))
                m_out.validations.push_back({shared(*r), ddl_effect::validation::kind::foreign, name});
    if (!work.empty())
        m_out.view = m_cur;
}

bool ddl::same_index(const relation_desc& a, const index_desc& x, const relation_desc& b, const index_desc& y)
{
    // An index's parts by name (an expression as its text), so the two tables' attnums need not agree.
    const auto parts = [](const relation_desc& r, const index_desc& i) {
        std::vector<std::string> out;
        for (size_t k = 0; k < i.columns.size(); ++k)
            out.push_back(i.columns[k] > 0 ? r.columns[static_cast<size_t>(i.columns[k] - 1)].name
                                           : "(" + (k < i.exprs.size() ? i.exprs[k] : std::string()) + ")");
        for (const int16_t c : i.include)
            out.push_back("+" + r.columns[static_cast<size_t>(c - 1)].name);
        return out;
    };
    return y.unique == x.unique && y.where_sql == x.where_sql && y.method == x.method && y.am == x.am &&
           y.nulls_not_distinct == x.nulls_not_distinct && y.desc == x.desc && y.opclass == x.opclass &&
           y.collation == x.collation && parts(b, y) == parts(a, x);
}

void ddl::link_indexes(relation_desc& part, const relation_desc& parent)
{
    for (const index_desc& x : parent.indexes)
    {
        if (std::any_of(part.indexes.begin(), part.indexes.end(), [&](const index_desc& y) { return y.parent == x.id; }))
            continue;
        for (index_desc& y : part.indexes)
            if (!y.parent && y.primary == x.primary && same_index(parent, x, part, y))
            {
                y.parent = x.id;
                break;
            }
    }
}

bool ddl::convert_column(relation_desc& r, const column_desc& col, const ast::alter_table_cmd& c)
{
    if (std::any_of(r.columns.begin(), r.columns.end(), [](const column_desc& x) { return x.generated_sql && !x.dropped; }))
        return fail("0A000", "ALTER COLUMN TYPE that changes the stored values of a table with a generated column is not "
                             "supported yet");
    if (!m_out.rewrites.empty())
        return fail("0A000", "ALTER COLUMN TYPE together with ADD PRIMARY KEY in one statement is not supported yet");
    auto it = std::find_if(m_out.conversions.begin(), m_out.conversions.end(),
                           [](const ddl_effect::conversion& x) { return !x.table; });
    if (it == m_out.conversions.end())
    {
        // The table as stored, under a name of its own, keeps the old trees for the INSERT to read.
        relation_desc h = r;
        h.id = m_env.new_oid();
        h.row_type = 0;
        h.name = "pg_alter_" + std::to_string(r.id);
        // A table kept by its primary key is read by that key, so the copy keeps the key alone, under a name of its own.
        std::erase_if(h.indexes, [](const index_desc& x) { return !x.primary; });
        for (index_desc& x : h.indexes)
        {
            x.id = m_env.new_oid();
            x.name = h.name + "_pkey";
        }
        h.constraints.clear();
        h.rowid_state = 0;
        for (column_desc& x : h.columns)
        {
            x.default_sql.reset();
            x.ident = column_desc::identity::none;
            x.not_null = false;
        }
        put(h);
        m_out.dropped.push_back(r.tree);
        const tree_id old = r.tree;
        r.tree = m_env.create_tree();
        for (index_desc& ix : r.indexes)
        {
            if (ix.tree == old)
            {
                ix.tree = r.tree;
                continue;
            }
            m_out.dropped.push_back(ix.tree);
            ix.tree = m_env.create_tree();
        }
        m_out.conversions.push_back({nullptr, h.id, {}});
        it = std::prev(m_out.conversions.end());
    }
    if (it->using_sql.count(col.attnum))
        return fail("0A000", "changing the type of column \"" + col.name + "\" twice in one statement is not supported yet");
    it->using_sql[col.attnum] = c.e ? ast::to_sql(*c.e) : quote_identifier(col.name);
    return true;
}

bool ddl::alter_sequence(const ast::alter_sequence_statement& s)
{
    m_out.tag = "ALTER SEQUENCE";
    const relation_desc* t = lookup(s.name, s.if_exists, "relation");
    if (!t)
    {
        if (!m_err.sqlstate.empty())
            return false;
        notice("relation \"" + s.name.last() + "\" does not exist, skipping");
        m_out.view = m_cur;
        return true;
    }
    if (t->k != relation_desc::kind::sequence || !t->sequence)
        return fail("42809", "\"" + t->name + "\" is not a sequence", s.name.loc);
    if (!owner(*t))
        return false;
    relation_desc r = *t;
    const int64_t increment = r.sequence->increment;
    std::optional<int64_t> restart;
    if (!sequence_from(s.options, *r.sequence, true, &restart))
        return false;
    if (restart)
        m_out.sequence_sets.emplace_back(r.sequence->state, *restart);
    else
        m_out.sequence_rebases.push_back({*r.sequence, r.name, increment});
    put(r);
    m_out.view = m_cur;
    return true;
}

bool ddl::alter_rename(const ast::alter_rename_statement& s)
{
    std::string upper = s.object;
    for (char& c : upper)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    m_out.tag = "ALTER " + upper;
    if (s.object == "trigger")
    {
        const relation_desc* r = lookup(s.on, false, "relation");
        if (!r)
            return false;
        auto it = std::find_if(r->triggers.begin(), r->triggers.end(),
                               [&](const trigger_desc& t) { return t.name == s.name.last(); });
        if (it == r->triggers.end())
            return fail("42704", "trigger \"" + s.name.last() + "\" for table \"" + r->name + "\" does not exist");
        if (!must_own(r->owner, "relation", r->name))
            return false;
        for (const trigger_desc& t : r->triggers)
            if (t.name == s.new_name)
                return fail("42710", "trigger \"" + s.new_name + "\" for relation \"" + r->name + "\" already exists");
        relation_desc copy = *r;
        for (trigger_desc& t : copy.triggers)
            if (t.name == s.name.last())
                t.name = s.new_name;
        std::sort(copy.triggers.begin(), copy.triggers.end(),
                  [](const trigger_desc& a, const trigger_desc& b) { return a.name < b.name; });
        put(copy);
        m_out.view = m_cur;
        return true;
    }
    if (s.object == "collation")
        return alter_collation(s);
    if (s.object == "schema")
    {
        const schema_desc* sc = m_cur->schema(s.name.last());
        if (!sc)
            return fail("3F000", "schema \"" + s.name.last() + "\" does not exist", s.name.loc);
        if (s.owner)
        {
            std::string to;
            if (!role_name(*s.owner, to, false))
                return false;
            if (to == sc->owner)
            {
                m_out.view = m_cur;
                return true;
            }
            const principal p = who();
            if (!p.superuser && !must_own(sc->owner, "schema", sc->name))
                return false;
            if (!p.superuser && !member_of(rcat(), p.user, to, false))
                return fail("42501", "must be able to SET ROLE \"" + to + "\"");
            const schema_desc old = *sc;
            move_acl(old.id, old.owner, to);
            schema_desc d = old;
            d.owner = to;
            std::vector<catalog_change> ch;
            catalog::put_schema(d, ch);
            apply(std::move(ch));
            m_out.view = m_cur;
            return true;
        }
        if (!must_own(sc->owner, "schema", sc->name))
            return false;
        if (m_cur->schema(s.new_name))
            return fail("42P06", "schema \"" + s.new_name + "\" already exists", s.loc);
        schema_desc d = *sc;
        d.name = s.new_name;
        std::vector<catalog_change> ch;
        catalog::put_schema(d, ch);
        apply(std::move(ch));
        m_out.view = m_cur;
        return true;
    }
    if (s.object == "index")
    {
        for (const auto& r : m_cur->relations())
            for (const index_desc& x : r->indexes)
                if (x.name == s.name.last())
                {
                    if (name_taken(r->schema, s.new_name))
                        return fail("42P07", "relation \"" + s.new_name + "\" already exists", s.loc);
                    relation_desc c = *r;
                    for (index_desc& y : c.indexes)
                        if (y.id == x.id)
                            y.name = s.new_name;
                    for (constraint_desc& k : c.constraints)
                        if (k.index == x.id)
                            k.name = s.new_name;
                    put(c);
                    m_out.view = m_cur;
                    return true;
                }
        if (s.if_exists)
        {
            notice("relation \"" + s.name.last() + "\" does not exist, skipping");
            m_out.view = m_cur;
            return true;
        }
        return fail("42P01", "relation \"" + s.name.last() + "\" does not exist", s.name.loc);
    }
    const relation_desc* r = lookup(s.name, s.if_exists, "relation");
    if (!r)
    {
        if (!m_err.sqlstate.empty())
            return false;
        notice("relation \"" + s.name.last() + "\" does not exist, skipping");
        m_out.view = m_cur;
        return true;
    }
    if (!owner(*r))
        return false;
    if (name_taken(r->schema, s.new_name))
        return fail("42P07", "relation \"" + s.new_name + "\" already exists", s.loc);
    relation_desc c = *r;
    c.name = s.new_name;
    put(c);
    m_out.view = m_cur;
    return true;
}

bool ddl::comment(const ast::comment_statement& s)
{
    m_out.tag = "COMMENT";
    comment_desc d;
    d.text = s.null_text ? "" : s.text;
    if (s.object == "schema")
    {
        const schema_desc* sc = m_cur->schema(s.name.last());
        if (!sc)
            return fail("3F000", "schema \"" + s.name.last() + "\" does not exist", s.name.loc);
        d.object = sc->id;
    }
    else if (s.object == "column")
    {
        ast::qname t = s.name;
        if (t.parts.size() < 2)
            return fail("42601", "column name must be qualified", s.name.loc);
        const std::string col = t.parts.back();
        t.parts.pop_back();
        const relation_desc* r = lookup(t, false, "relation");
        if (!r)
            return false;
        const column_desc* c = r->column(col);
        if (!c)
            return fail("42703", "column \"" + col + "\" of relation \"" + r->name + "\" does not exist", s.name.loc);
        d.object = r->id;
        d.sub = c->attnum;
    }
    else if (s.object == "constraint")
    {
        const relation_desc* r = lookup(s.name, false, "relation");
        if (!r)
            return false;
        const auto it = std::find_if(r->constraints.begin(), r->constraints.end(),
                                     [&](const constraint_desc& k) { return k.name == s.constraint; });
        if (it == r->constraints.end())
            return fail("42704", "constraint \"" + s.constraint + "\" for table \"" + r->name + "\" does not exist");
        if (!must_own(r->owner, "relation", r->name))
            return false;
        d.object = it->id;
    }
    else if (s.object == "trigger")
    {
        const relation_desc* r = lookup(s.name, false, "relation");
        if (!r)
            return false;
        for (const trigger_desc& t : r->triggers)
            if (t.name == s.constraint)
                d.object = t.id;
        if (!d.object)
            return fail("42704", "trigger \"" + s.constraint + "\" for table \"" + r->name + "\" does not exist");
        if (!must_own(r->owner, "relation", r->name))
            return false;
    }
    else if (s.object == "domain constraint")
    {
        const domain_desc* dom = domain_named(s.name);
        if (!dom)
            return fail("42704", "type \"" + s.name.last() + "\" does not exist");
        oid id = s.constraint == dom->not_null_name ? dom->not_null_id : 0;
        for (const domain_desc::check& k : dom->checks)
            if (k.name == s.constraint)
                id = k.id;
        if (!id)
            return fail("42704", "constraint \"" + s.constraint + "\" for domain " + dom->name + " does not exist");
        if (!must_own(dom->owner, "type", dom->name))
            return false;
        d.object = id;
    }
    else if (s.object == "index")
    {
        for (const auto& r : m_cur->relations())
            for (const index_desc& x : r->indexes)
                if (x.name == s.name.last())
                    d.object = x.id;
        if (!d.object)
            return fail("42704", "index \"" + s.name.last() + "\" does not exist", s.name.loc);
    }
    else if (s.object == "table" || s.object == "view" || s.object == "sequence" || s.object == "materialized view")
    {
        const relation_desc* r = lookup(s.name, false, "relation");
        if (!r)
            return false;
        d.object = r->id;
    }
    else if (s.object == "extension")
    {
        const extension_desc* x = m_cur->extension(s.name.last());
        if (!x)
            return fail("42704", "extension \"" + s.name.last() + "\" does not exist", s.name.loc);
        d.object = x->id;
    }
    else
        return fail("0A000", "COMMENT ON " + s.object + " is not supported yet", s.loc);
    std::vector<catalog_change> ch;
    catalog::put_comment(d, ch);
    apply(std::move(ch));
    m_out.view = m_cur;
    return true;
}

// ── roles and privileges ────────────────────────────────────────────────────

principal ddl::who() const
{
    principal scratch;
    principal p = who_of(m_cx, scratch);
    p.superuser = p.superuser || m_cx.superuser;
    return p;
}

bool ddl::is_account(std::string_view name) const
{
    if (m_cx.accounts)
        for (const account_role& a : *m_cx.accounts)
            if (a.name == name)
                return true;
    return false;
}

bool ddl::role_exists(std::string_view name) const
{
    return name == bootstrap_role || rcat().role(name) || is_account(name);
}

bool ddl::role_name(const ast::role_spec& r, std::string& out, bool public_ok)
{
    using R = ast::role_spec::type;
    switch (r.t)
    {
    case R::public_:
        if (!public_ok)
            return fail("42704", "role \"public\" does not exist");
        out.clear();
        return true;
    case R::current_user:
    case R::current_role: out = m_cx.user; return true;
    case R::session_user: out = m_cx.session_user.empty() ? m_cx.user : m_cx.session_user; return true;
    case R::name: break;
    }
    if (!role_exists(r.name))
        return fail("42704", "role \"" + r.name + "\" does not exist");
    out = r.name;
    return true;
}

bool ddl::must_own(std::string_view owner, const char* what, const std::string& name)
{
    const principal p = who();
    if (p.superuser || p.has(owner))
        return true;
    return fail("42501", std::string("must be owner of ") + what + " " + name);
}

bool ddl::may_create_in(const schema_desc& s, ast::loc_t loc)
{
    const principal p = who();
    if (p.superuser || (rights_of(*m_cur, s.id, acl::object::schema, s.owner, p) & acl::create))
        return true;
    return fail("42501", "permission denied for schema " + s.name, loc);
}

void ddl::write_acl(oid object, const std::string& owner, std::vector<privilege_desc> items, bool global)
{
    std::erase_if(items, [](const privilege_desc& d) { return d.rights == 0 && d.grant_options == 0; });
    // An ACL emptied of all rights is still explicit: the owner's row with none keeps it from its default.
    if (items.empty())
    {
        privilege_desc d;
        d.object = object;
        d.grantee = owner;
        d.grantor = owner;
        items.push_back(d);
    }
    std::vector<catalog_change> ch;
    // Every row goes that is no item now, and each written under its grantee alone, which comes back keyed by both.
    for (const privilege_desc* old : (global ? rcat() : *m_cur).privileges(object))
        if (old->by_grantee_key || std::none_of(items.begin(), items.end(), [&](const privilege_desc& d) {
                return d.grantee == old->grantee && d.grantor == old->grantor;
            }))
            catalog::drop_privilege(*old, ch);
    uint32_t order = 0;
    for (privilege_desc& d : items)
    {
        d.object = object;
        d.order = order++;
        catalog::put_privilege(d, ch);
    }
    if (global)
        apply_global(std::move(ch));
    else
        apply(std::move(ch));
}

void ddl::drop_acl(oid object)
{
    std::vector<catalog_change> ch;
    for (const privilege_desc* p : m_cur->privileges(object))
        catalog::drop_privilege(*p, ch);
    if (!ch.empty())
        apply(std::move(ch));
}

void ddl::move_acl(oid object, const std::string& from, const std::string& to, bool global)
{
    std::vector<const privilege_desc*> rows = (global ? rcat() : *m_cur).privileges(object);
    if (rows.empty())
        return;
    std::vector<privilege_desc> items;
    for (const privilege_desc* p : rows)
        items.push_back(*p);
    std::sort(items.begin(), items.end(), [](const auto& a, const auto& b) { return a.order < b.order; });
    // The new owner takes the old one's item, merged into its own where it had one, as aclnewowner does.
    for (privilege_desc& d : items)
    {
        if (d.grantor == from)
            d.grantor = to;
        if (d.grantee == from)
            d.grantee = to;
    }
    std::vector<privilege_desc> merged;
    for (const privilege_desc& d : items)
    {
        auto it = std::find_if(merged.begin(), merged.end(),
                               [&](const auto& m) { return m.grantee == d.grantee && m.grantor == d.grantor; });
        if (it == merged.end())
            merged.push_back(d);
        else
        {
            it->rights |= d.rights;
            it->grant_options |= d.grant_options;
        }
    }
    write_acl(object, to, std::move(merged), global);
}

bool ddl::owner_to(const relation_desc& t, const ast::role_spec& spec, relation_desc& r)
{
    std::string to;
    if (!role_name(spec, to, false))
        return false;
    if (to == t.owner)
        return true;
    const principal p = who();
    if (!p.superuser)
    {
        if (!must_own(t.owner, t.k == relation_desc::kind::view ? "view" : t.k == relation_desc::kind::sequence ? "sequence" : "table", t.name))
            return false;
        if (!member_of(rcat(), p.user, to, false))
            return fail("42501", "must be able to SET ROLE \"" + to + "\"");
        const schema_desc* sc = m_cur->schema(t.schema);
        principal np = principal_of(rcat(), to, false, m_cx.accounts.get());
        add_database_owner(np, rcat(), m_cx.database_name);
        if (sc && !(rights_of(*m_cur, sc->id, acl::object::schema, sc->owner, np) & acl::create))
            return fail("42501", "permission denied for schema " + sc->name);
    }
    move_acl(t.id, t.owner, to);
    r.owner = to;
    // The sequences a table owns change hands with it.
    for (const auto& s : m_cur->relations())
        if (s->k == relation_desc::kind::sequence && s->sequence && s->sequence->owned_by_relation == t.id &&
            s->owner != to)
        {
            move_acl(s->id, s->owner, to);
            relation_desc c = *s;
            c.owner = to;
            put(c);
        }
    return true;
}

bool ddl::grant(const ast::grant_statement& s)
{
    m_out.tag = s.grant ? "GRANT" : "REVOKE";
    using T = ast::grant_statement::target;
    switch (s.on)
    {
    case T::function:
    case T::all_functions:
        return fail("0A000", "functions are built in here, and PUBLIC may run each: their privileges do not change");
    case T::type:
    case T::domain: return fail("0A000", "privileges on types are not supported: every type is usable by PUBLIC");
    case T::language: return fail("0A000", "privileges on languages are not supported: no language can be added");
    default: break;
    }
    for (const auto& c : s.columns)
        if (!c.empty())
            return fail("0A000", "column privileges are not supported yet: grant on the table");
    // The objects with their kind and owner.
    struct target
    {
        oid id;
        acl::object k;
        std::string owner, name;
        bool global{false};   // a database's, in socketley_global
    };
    std::vector<target> targets;
    for (const ast::qname& n : s.objects)
    {
        if (s.on == T::schema)
        {
            const schema_desc* sc = m_cur->schema(n.last());
            if (!sc)
                return fail("3F000", "schema \"" + n.last() + "\" does not exist", n.loc);
            targets.push_back({sc->id, acl::object::schema, sc->owner, sc->name});
        }
        else if (s.on == T::database)
        {
            if (m_g)
            {
                const database_desc* d = m_g->database(n.last());
                if (!d)
                    return fail("3D000", "database \"" + n.last() + "\" does not exist", n.loc);
                targets.push_back({d->id, acl::object::database, d->owner, d->name, true});
                continue;
            }
            if (n.last() != m_cx.database_name)
                return fail("3D000", "database \"" + n.last() + "\" does not exist", n.loc);
            targets.push_back({database_acl_oid, acl::object::database, std::string(bootstrap_role), n.last()});
        }
        else if (s.on == T::all_tables || s.on == T::all_sequences)
        {
            const schema_desc* sc = m_cur->schema(n.last());
            if (!sc)
                return fail("3F000", "schema \"" + n.last() + "\" does not exist", n.loc);
            for (const auto& r : m_cur->relations())
                if (r->schema == sc->id && (s.on == T::all_sequences) == (r->k == relation_desc::kind::sequence))
                    targets.push_back({r->id,
                                       r->k == relation_desc::kind::sequence ? acl::object::sequence : acl::object::table,
                                       r->owner, r->name});
        }
        else
        {
            const relation_desc* r = lookup(n, false, "relation");
            if (!r)
                return false;
            if (s.on == T::sequence && r->k != relation_desc::kind::sequence)
                return fail("42809", "\"" + r->name + "\" is not a sequence", n.loc);
            targets.push_back({r->id, r->k == relation_desc::kind::sequence ? acl::object::sequence : acl::object::table,
                               r->owner, r->name});
        }
    }
    std::vector<std::string> grantees;
    for (const ast::role_spec& g : s.grantees)
    {
        std::string name;
        if (!role_name(g, name, true))
            return false;
        grantees.push_back(name);
    }
    const principal p = who();
    // GRANTED BY: that role grants, when the current one has its privileges.
    std::optional<std::string> by;
    principal by_p;
    if (s.granted_by)
    {
        by.emplace();
        if (!role_name(*s.granted_by, *by, false))
            return false;
        if (!p.superuser && !p.has(*by))
            return fail("42501", "must inherit privileges of role \"" + *by + "\"");
        by_p = principal_of(rcat(), *by, false, m_cx.accounts.get());
    }
    for (const target& t : targets)
    {
        uint32_t want = 0;
        if (s.privileges.empty())
            want = acl::all(t.k);
        for (const std::string& name : s.privileges)
        {
            const uint32_t b = acl::bit(name);
            // A sequence named as a table takes only a sequence's rights, as Postgres warns and goes on.
            if (!(acl::all(t.k) & b))
            {
                if (t.k == acl::object::sequence && s.on != T::sequence && s.on != T::all_sequences)
                {
                    notice("WARNING:  sequence \"" + t.name + "\" only supports USAGE, SELECT, and UPDATE privileges");
                    continue;
                }
                std::string up = name;
                for (char& c : up)
                    c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                return fail("0LP01", "invalid privilege type " + up + " for " + acl::kind_name(t.k));
            }
            want |= b;
        }
        // Who grants: GRANTED BY's role with the options it holds itself, the owner when the current role is it (or a
        // superuser), else the current role with the grant options it has.
        std::string grantor = t.owner;
        uint32_t avail = acl::all(t.k);
        const catalog_view& on = t.global ? *m_g : *m_cur;
        if (by || (!p.superuser && !p.has(t.owner)))
        {
            const principal& g = by ? by_p : p;
            grantor = g.user;
            if (by && *by != t.owner)
            {
                avail = 0;
                for (const privilege_desc* d : on.privileges(t.id))
                    if (d->grantee == *by)
                        avail |= d->grant_options;
            }
            else if (!by)
                avail = grant_options_of(on, t.id, t.k, t.owner, p);
            if (avail == 0 && !(rights_of(on, t.id, t.k, t.owner, g)))
                return fail("42501", "permission denied for " + acl::kind_name(t.k) + " " + t.name);
            if ((want & avail) == 0)
            {
                notice(std::string("WARNING:  no privileges ") + (s.grant ? "were granted" : "could be revoked") +
                       " for \"" + t.name + "\"");
                continue;
            }
            if ((want & avail) != want)
                notice(std::string("WARNING:  not all privileges ") + (s.grant ? "were granted" : "could be revoked") +
                       " for \"" + t.name + "\"");
            want &= avail;
        }
        std::vector<privilege_desc> items = acl_of(t.global ? *m_g : *m_cur, t.id, t.k, t.owner);
        for (const std::string& g : grantees)
        {
            // An item is a grantee's rights from one grantor: another grantor's stay apart, and a revoke takes its own.
            auto it = std::find_if(items.begin(), items.end(),
                                   [&](const privilege_desc& d) { return d.grantee == g && d.grantor == grantor; });
            if (s.grant)
            {
                if (it == items.end())
                {
                    privilege_desc d;
                    d.grantee = g;
                    d.grantor = grantor;
                    items.push_back(d);
                    it = items.end() - 1;
                }
                it->rights |= want;
                if (s.grant_option)
                {
                    if (g.empty())
                        return fail("0LP01", "grant options can only be granted to roles");
                    it->grant_options |= want;
                }
                continue;
            }
            if (it == items.end())
                continue;
            // What goes: the grant options alone with GRANT OPTION FOR, else the rights and their options.
            const uint32_t lose_options = it->grant_options & want;
            const uint32_t lose_rights = s.grant_option ? 0 : (it->rights & want);
            // Rights this grantee passed on with those options: CASCADE takes them too, else they hold the revoke.
            if (lose_options)
                for (privilege_desc& other : items)
                    if (&other != &*it && other.grantor == g && !g.empty() && (other.rights & lose_options))
                    {
                        if (!s.cascade)
                            return fail("2BP01", "dependent privileges exist\nHINT:  Use CASCADE to revoke them too.");
                        other.rights &= ~lose_options;
                        other.grant_options &= ~lose_options;
                    }
            it->grant_options &= ~lose_options;
            it->rights &= ~lose_rights;
        }
        write_acl(t.id, t.owner, std::move(items), t.global);
    }
    m_out.view = m_cur;
    return true;
}

bool ddl::grant_role(const ast::grant_role_statement& s)
{
    m_out.tag = s.grant ? "GRANT ROLE" : "REVOKE ROLE";
    const principal p = who();
    std::vector<std::string> members;
    for (const ast::role_spec& g : s.grantees)
    {
        std::string name;
        if (!role_name(g, name, false))
            return false;
        members.push_back(name);
    }
    std::string grantor = p.user;
    if (s.granted_by && !role_name(*s.granted_by, grantor, false))
        return false;
    for (const std::string& rn : s.roles)
    {
        const role_desc* r = rcat().role(rn);
        if (!r)
        {
            if (is_account(rn) || rn == bootstrap_role)
                return fail("0A000", "role \"" + rn + "\" is an account of --users or the bootstrap role: it takes no members");
            return fail("42704", "role \"" + rn + "\" does not exist");
        }
        // A superuser, or who holds ADMIN OPTION on it; a superuser role is granted by superusers alone.
        if (!p.superuser && (r->superuser || !admin_of(rcat(), p.user, rn)))
            return fail("42501", "permission denied to " + std::string(s.grant ? "grant" : "revoke") + " role \"" + rn +
                                     "\"\nDETAIL:  Only roles with the ADMIN option on role \"" + rn + "\" may " +
                                     (s.grant ? "grant" : "revoke") + " this role.");
        role_desc d = *r;
        for (const std::string& m : members)
        {
            if (s.grant && member_of(rcat(), rn, m, false))
                return fail("0LP01", "role \"" + rn + "\" is a member of role \"" + m + "\"");
            auto it = std::find_if(d.members.begin(), d.members.end(), [&](const auto& x) { return x.name == m; });
            if (s.grant)
            {
                if (it == d.members.end())
                {
                    role_desc::member x;
                    x.name = m;
                    x.grantor = grantor;
                    x.admin = s.admin_option;
                    x.inherit = !s.no_inherit;
                    x.set = !s.no_set;
                    d.members.push_back(x);
                    continue;
                }
                if (!s.admin_option && !s.no_inherit && !s.no_set)
                    notice("role \"" + m + "\" has already been granted membership in role \"" + rn + "\" by role \"" +
                           it->grantor + "\"");
                it->admin = it->admin || s.admin_option;
                it->inherit = it->inherit && !s.no_inherit;
                it->set = it->set && !s.no_set;
                continue;
            }
            // A revoke takes back only what this grantor gave, as in Postgres 16.
            if (it == d.members.end() || it->grantor != grantor)
            {
                notice("WARNING:  role \"" + m + "\" has not been granted membership in role \"" + rn + "\" by role \"" +
                       grantor + "\"");
                continue;
            }
            if (s.admin_option)
                it->admin = false;
            else if (s.no_inherit)
                it->inherit = false;
            else if (s.no_set)
                it->set = false;
            else
                d.members.erase(it);
        }
        std::vector<catalog_change> ch;
        catalog::put_role(d, ch);
        apply_global(std::move(ch));
    }
    m_out.view = m_cur;
    return true;
}

bool ddl::role_statement(const ast::role_statement& s)
{
    using R = ast::role_statement::type;
    switch (s.t)
    {
    case R::create: return create_role(s);
    case R::alter: return alter_role(s);
    case R::drop: return drop_roles(s);
    case R::drop_owned: return drop_owned(s);
    case R::reassign_owned: return reassign_owned(s);
    }
    return fail("XX000", "not a role statement");
}

bool ddl::role_options(const ast::role_statement& s, role_desc& d, bool create, bool& changes_super)
{
    changes_super = false;
    for (const ast::option& o : s.options)
    {
        const std::string& n = o.name;
        const bool off = n.size() > 2 && n.compare(0, 2, "no") == 0 && n != "nologin" ? true : n == "nologin";
        const std::string base = n == "nologin" ? "login" : off ? n.substr(2) : n;
        if (base == "superuser")
            d.superuser = !off, changes_super = true;
        else if (base == "createdb")
            d.createdb = !off;
        else if (base == "createrole")
            d.createrole = !off;
        else if (base == "inherit")
            d.inherit = !off;
        else if (base == "login")
            d.login = !off;
        else if (base == "replication")
            d.replication = !off, changes_super = true;
        else if (base == "bypassrls")
            d.bypassrls = !off, changes_super = true;
        else if (n == "connection limit")
            d.connection_limit = static_cast<int32_t>(std::strtol(o.value.c_str(), nullptr, 10));
        else if (n == "valid until")
        {
            zone utc;
            int64_t at = 0;
            db_error e;
            if (o.value != "infinity" && (!dt::zone_by_name("UTC", nullptr, utc, e) ||
                                          !dt::parse(o.value, dt::what::timestamptz, &utc, 0, -1, at, e)))
                return fail(e.sqlstate.empty() ? "22007" : e.sqlstate, e.message);
            d.valid_until = o.value;
        }
        else if (n == "sysid")
            notice("SYSID can no longer be specified");
        else if (n == "password")
        {
            if (o.k != ast::option::kind::string)
                d.password.clear();
            else if (o.value.empty())
            {
                notice("empty string is not a valid password, clearing password");
                d.password.clear();
            }
            else if (o.value.rfind("SCRAM-SHA-256$", 0) == 0)
            {
                socketley::sasl::scram_credential c;
                if (!pg::parse_verifier(o.value, c))
                    return fail("22023", "the SCRAM-SHA-256 verifier does not read");
                d.password = o.value;
            }
            else if (o.value.size() == 35 && o.value.rfind("md5", 0) == 0)
                return fail("0A000", "MD5 password hashes are not taken: give the password or a SCRAM-SHA-256 verifier");
            else
                d.password = pg::make_verifier(o.value);
        }
        else if (!create)
            return fail("0A000", "ALTER ROLE does not take " + n);
    }
    return true;
}

bool ddl::create_role(const ast::role_statement& s)
{
    m_out.tag = "CREATE ROLE";
    const principal p = who();
    const role_desc* self = rcat().role(p.user);
    if (!p.superuser && !(self && self->createrole))
        return fail("42501", "permission denied to create role\nDETAIL:  Only roles with the CREATEROLE attribute may "
                             "create roles.");
    const ast::role_spec& spec = s.names.at(0);
    const std::string& name = spec.name;
    if (spec.t != ast::role_spec::type::name || name == "none")
        return fail("42939", "role name \"" + name + "\" is reserved", spec.loc);
    if (name.rfind("pg_", 0) == 0)
        return fail("42939", "role name \"" + name + "\" is reserved\nDETAIL:  Role names starting with \"pg_\" are "
                             "reserved.");
    if (role_exists(name))
        return fail("42710", "role \"" + name + "\" already exists");
    role_desc d;
    d.id = m_env.new_oid();
    d.name = name;
    d.login = s.user;
    bool super = false;
    if (!role_options(s, d, true, super))
        return false;
    if (super && !p.superuser)
        return fail("42501", "permission denied to create role\nDETAIL:  Only roles with the SUPERUSER attribute may "
                             "create roles with the SUPERUSER attribute.");
    if (!p.superuser && (d.createdb && !(self && self->createdb)))
        return fail("42501", "permission denied to create role\nDETAIL:  Only roles with the CREATEDB attribute may "
                             "create roles with the CREATEDB attribute.");
    // A CREATEROLE role that makes one administers it, as Postgres 16 grants that implicitly.
    if (!p.superuser)
        d.members.push_back({p.user, std::string(bootstrap_role), true, false, false});
    std::vector<catalog_change> ch;
    for (const ast::option& o : s.options)
        if (o.name == "role" || o.name == "admin")
            for (const std::string& m : o.list)
            {
                if (!role_exists(m))
                    return fail("42704", "role \"" + m + "\" does not exist");
                d.members.push_back({m, p.user, o.name == "admin", true, true});
            }
    catalog::put_role(d, ch);
    apply_global(std::move(ch));
    for (const ast::option& o : s.options)
        if (o.name == "in role")
            for (const std::string& rn : o.list)
            {
                const role_desc* r = rcat().role(rn);
                if (!r)
                    return fail("42704", "role \"" + rn + "\" does not exist");
                if (!p.superuser && !admin_of(rcat(), p.user, rn))
                    return fail("42501", "permission denied to grant role \"" + rn + "\"");
                role_desc c = *r;
                c.members.push_back({name, p.user, false, true, true});
                std::vector<catalog_change> more;
                catalog::put_role(c, more);
                apply_global(std::move(more));
            }
    m_out.view = m_cur;
    return true;
}

bool ddl::alter_role(const ast::role_statement& s)
{
    m_out.tag = "ALTER ROLE";
    std::string name;
    if (!role_name(s.names.at(0), name, false))
        return false;
    const role_desc* r = rcat().role(name);
    if (!r)
        return fail("0A000", "role \"" + name + "\" is " +
                                 (name == bootstrap_role ? std::string("the bootstrap role")
                                                         : std::string("an account of --users: change it there")));
    const principal p = who();
    const role_desc* self = rcat().role(p.user);
    role_desc d = *r;
    if (!s.new_name.empty())
    {
        if (name == (m_cx.session_user.empty() ? m_cx.user : m_cx.session_user))
            return fail("0A000", "session user cannot be renamed");
        if (name == m_cx.user)
            return fail("0A000", "current user cannot be renamed");
        if (!p.superuser && (r->superuser || !(self && self->createrole) || !admin_of(rcat(), p.user, name)))
            return fail("42501", "permission denied to rename role");
        if (s.new_name.rfind("pg_", 0) == 0)
            return fail("42939", "role name \"" + s.new_name + "\" is reserved");
        if (role_exists(s.new_name))
            return fail("42710", "role \"" + s.new_name + "\" already exists");
        m_out.tag = "ALTER ROLE";
        return rename_role(name, s.new_name);
    }
    for (const ast::option& o : s.options)
    {
        if (o.name == "in database")
            return fail("0A000", "ALTER ROLE ... IN DATABASE is not supported yet");
        if (o.name == "set" || o.name == "reset")
        {
            if (!p.superuser && name != p.user && !admin_of(rcat(), p.user, name))
                return fail("42501", "permission denied to alter role");
            const std::string key = o.value + "=";
            std::erase_if(d.config, [&](const std::string& c) {
                return o.value == "all" ? o.name == "reset" : c.rfind(key, 0) == 0;
            });
            if (o.name == "set" && o.k == ast::option::kind::list)
            {
                std::string v;
                for (size_t i = 0; i < o.list.size(); ++i)
                    v += (i ? ", " : "") + o.list[i];
                d.config.push_back(key + v);
            }
            else if (o.name == "set" && o.k == ast::option::kind::star)
                return fail("0A000", "SET ... FROM CURRENT is not supported for roles");
            std::vector<catalog_change> ch;
            catalog::put_role(d, ch);
            apply_global(std::move(ch));
            m_out.view = m_cur;
            return true;
        }
    }
    bool super = false;
    if (!role_options(s, d, false, super))
        return false;
    const bool only_password = s.options.size() == 1 && s.options[0].name == "password";
    if (!p.superuser)
    {
        if (r->superuser)
            return fail("42501", "permission denied to alter role\nDETAIL:  Only roles with the SUPERUSER attribute may "
                                 "alter roles with the SUPERUSER attribute.");
        for (const char* a : {"superuser", "replication", "bypassrls"})
            for (const ast::option& o : s.options)
                if (o.name == a || o.name == std::string("no") + a)
                {
                    std::string up = a;
                    for (char& c : up)
                        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                    return fail("42501", "permission denied to alter role\nDETAIL:  Only roles with the " +
                                             std::string(up == "BYPASSRLS" || up == "REPLICATION" ? up : "SUPERUSER") +
                                             " attribute may change the " + up + " attribute.");
                }
        if (!(only_password && name == p.user) && !((self && self->createrole) && admin_of(rcat(), p.user, name)))
            return fail("42501", "permission denied to alter role\nDETAIL:  Only roles with the CREATEROLE attribute "
                                 "and the ADMIN option on role \"" + name + "\" may alter this role.");
    }
    std::vector<catalog_change> ch;
    catalog::put_role(d, ch);
    apply_global(std::move(ch));
    m_out.view = m_cur;
    return true;
}

bool ddl::rename_role(const std::string& from, const std::string& to)
{
    std::vector<catalog_change> ch;
    for (const role_desc& r : rcat().roles())
    {
        role_desc d = r;
        bool changed = false;
        if (d.name == from)
            d.name = to, changed = true;
        for (role_desc::member& m : d.members)
        {
            if (m.name == from)
                m.name = to, changed = true;
            if (m.grantor == from)
                m.grantor = to, changed = true;
        }
        if (changed)
            catalog::put_role(d, ch);
    }
    apply_global(std::move(ch));
    for (const auto& r : m_cur->relations())
    {
        move_names_in_acl(r->id, from, to);
        relation_desc c = *r;
        bool changed = false;
        if (c.owner == from)
            c.owner = to, changed = true;
        for (policy_desc& p : c.policies)
            for (std::string& n : p.roles)
                if (n == from)
                    n = to, changed = true;
        if (changed)
            put(c);
    }
    for (const schema_desc& sc : m_cur->schemas())
    {
        move_names_in_acl(sc.id, from, to);
        if (sc.owner == from)
        {
            schema_desc d = sc;
            d.owner = to;
            std::vector<catalog_change> more;
            catalog::put_schema(d, more);
            apply(std::move(more));
        }
    }
    if (m_g)
        for (const database_desc& db : std::vector<database_desc>(m_g->databases()))
        {
            move_names_in_acl(db.id, from, to, true);
            if (db.owner == from)
            {
                database_desc d = db;
                d.owner = to;
                std::vector<catalog_change> more;
                catalog::put_database(d, more);
                apply_global(std::move(more));
            }
        }
    else
        move_names_in_acl(database_acl_oid, from, to);
    m_out.view = m_cur;
    return true;
}

void ddl::move_names_in_acl(oid object, const std::string& from, const std::string& to, bool global)
{
    std::vector<const privilege_desc*> rows = (global ? rcat() : *m_cur).privileges(object);
    bool any = false;
    for (const privilege_desc* p : rows)
        any = any || p->grantee == from || p->grantor == from;
    if (!any)
        return;
    std::vector<privilege_desc> items;
    for (const privilege_desc* p : rows)
    {
        privilege_desc d = *p;
        if (d.grantee == from)
            d.grantee = to;
        if (d.grantor == from)
            d.grantor = to;
        items.push_back(d);
    }
    std::sort(items.begin(), items.end(), [](const auto& a, const auto& b) { return a.order < b.order; });
    write_acl(object, to, std::move(items), global);
}

// Each object of a database's catalog `v` a role owns or holds rights on, as pg_shdepend has a row for it: `f(role,
// line)` once per row, `line()` its description as Postgres' DETAIL gives it.
template <class F>
void each_dependent(const catalog_view& v, F&& f)
{
    const auto schema_name = [&](oid id) {
        const schema_desc* s = v.schema(id);
        return s ? s->name : std::string();
    };
    // A relation outside public is named with its schema, as getObjectDescription does.
    const auto named = [&](const relation_desc& r) {
        return r.schema == public_namespace ? r.name : schema_name(r.schema) + "." + r.name;
    };
    const auto type_named = [&](oid sc, const std::string& n) { return sc == public_namespace ? n : schema_name(sc) + "." + n; };
    for (const schema_desc& sc : v.schemas())
        f(sc.owner, [&] { return "owner of schema " + sc.name; });
    for (const auto& r : v.relations())
        f(r->owner, [&] { return "owner of " + relation_kind_name(*r) + " " + named(*r); });
    for (const auto& r : v.relations())
        for (const policy_desc& p : r->policies)
            for (const std::string& role : p.roles)
                f(role, [&] { return "target of policy " + p.name + " on table " + named(*r); });
    for (const enum_desc& e : v.enums())
        f(e.owner, [&] { return "owner of type " + type_named(e.schema, e.name); });
    for (const domain_desc& d : v.domains())
        f(d.owner, [&] { return "owner of type " + type_named(d.schema, d.name); });
    for (const range_desc& r : v.ranges())
        f(r.owner, [&] { return "owner of type " + type_named(r.schema, r.name); });
    static const std::vector<std::string> path{"pg_catalog", "public"};
    for (const operator_desc& o : v.operators())
        f(o.owner, [&] {
            const auto t = [&](type_oid x) { return x ? format_type(v, x, -1, path) : std::string("NONE"); };
            return "owner of operator " + (o.schema == public_namespace ? std::string() : schema_name(o.schema) + ".") +
                   o.name + "(" + t(o.left) + "," + t(o.right) + ")";
        });
    for (const privilege_desc& p : v.all_privileges())
    {
        if (!p.rights)
            continue;
        const relation_desc* r = v.relation(p.object);
        const schema_desc* sc = r ? nullptr : v.schema(p.object);
        if (!r && !sc)
            continue;
        const std::string& owner = r ? r->owner : sc->owner;
        const auto line = [&] { return r ? "privileges for " + relation_kind_name(*r) + " " + named(*r) : "privileges for schema " + sc->name; };
        for (const std::string* role : {&p.grantee, &p.grantor})
            if (!role->empty() && *role != owner && (role == &p.grantee || p.grantor != p.grantee))
                f(*role, line);
    }
}

catalog_view::role_refs counted_refs(const catalog_view& v)
{
    std::map<std::string, uint32_t, std::less<>> n;
    each_dependent(v, [&](const std::string& role, const auto&) {
        // The bootstrap role is pinned, as in Postgres: nothing of it is recorded, since it is never dropped.
        if (!role.empty() && role != bootstrap_role)
            ++n[role];
    });
    return {n.begin(), n.end()};
}

// What a role owns or holds rights on, as Postgres' DETAIL lists it; empty when nothing.
std::string ddl::dependents_of(const std::string& role) const
{
    std::string out;
    const auto add = [&](std::string line) { out += (out.empty() ? "" : "\n") + line; };
    each_dependent(*m_cur, [&](const std::string& r, const auto& line) {
        if (r == role)
            add(line());
    });
    if (!m_g)
        for (const privilege_desc& p : m_cur->all_privileges())
            if ((p.grantee == role || p.grantor == role) && p.rights && p.object == database_acl_oid)
                add("privileges for database " + m_cx.database_name);
    if (m_g)
    {
        for (const database_desc& d : m_g->databases())
        {
            if (d.owner == role)
                add("owner of database " + d.name);
            for (const privilege_desc* p : m_g->privileges(d.id))
                if ((p->grantee == role || p->grantor == role) && p->rights && d.owner != role)
                    add("privileges for database " + d.name);
        }
        // Another database's objects are counted, as Postgres counts the rows of pg_shdepend it cannot describe.
        for (const database_desc& d : m_g->databases())
            if (const catalog_view::role_refs* refs = m_g->refs_of(d.id); refs && d.name != m_cx.database_name)
                for (const auto& [r, n] : *refs)
                    if (r == role && n)
                        add(std::to_string(n) + (n == 1 ? " object" : " objects") + " in database " + d.name);
    }
    return out;
}

bool ddl::drop_roles(const ast::role_statement& s)
{
    m_out.tag = "DROP ROLE";
    const principal p = who();
    const role_desc* self = rcat().role(p.user);
    for (const ast::role_spec& spec : s.names)
    {
        if (spec.t != ast::role_spec::type::name)
            return fail("42704", "cannot use special role specifier in DROP ROLE");
        const std::string& name = spec.name;
        const role_desc* r = rcat().role(name);
        if (!r)
        {
            if (is_account(name) || name == bootstrap_role)
                return fail("0A000", "role \"" + name + "\" is " +
                                         (name == bootstrap_role ? std::string("the bootstrap role")
                                                                 : std::string("an account of --users: remove it there")));
            if (s.if_exists)
            {
                notice("role \"" + name + "\" does not exist, skipping");
                continue;
            }
            return fail("42704", "role \"" + name + "\" does not exist");
        }
        if (name == m_cx.user)
            return fail("55006", "current user cannot be dropped");
        if (name == m_cx.session_user)
            return fail("55006", "session user cannot be dropped");
        if (!p.superuser && (r->superuser || !(self && self->createrole) || !admin_of(rcat(), p.user, name)))
            return fail("42501", "permission denied to drop role\nDETAIL:  Only roles with the CREATEROLE attribute and "
                                 "the ADMIN option on role \"" + name + "\" may drop this role.");
        if (const std::string deps = dependents_of(name); !deps.empty())
            return fail("2BP01", "role \"" + name + "\" cannot be dropped because some objects depend on it\nDETAIL:  " +
                                     deps);
        std::vector<catalog_change> ch;
        catalog::drop_role(*r, ch);
        // Its memberships in other roles go with it.
        for (const role_desc& o : rcat().roles())
            if (o.id != r->id && std::any_of(o.members.begin(), o.members.end(), [&](const auto& m) {
                    return m.name == name || m.grantor == name;
                }))
            {
                role_desc c = o;
                std::erase_if(c.members, [&](const auto& m) { return m.name == name; });
                for (role_desc::member& m : c.members)
                    if (m.grantor == name)
                        m.grantor = std::string(bootstrap_role);
                catalog::put_role(c, ch);
            }
        apply_global(std::move(ch));
    }
    m_out.view = m_cur;
    return true;
}

bool ddl::owned_by(const ast::role_statement& s, std::vector<std::string>& roles)
{
    const principal p = who();
    for (const ast::role_spec& spec : s.names)
    {
        std::string n;
        if (!role_name(spec, n, false))
            return false;
        if (!p.superuser && !p.has(n))
            return fail("42501", std::string("permission denied to ") +
                                     (s.t == ast::role_statement::type::drop_owned ? "drop" : "reassign") +
                                     " objects\nDETAIL:  Only roles with privileges of role \"" + n +
                                     "\" may reassign objects owned by it.");
        roles.push_back(n);
    }
    return true;
}

bool ddl::drop_owned(const ast::role_statement& s)
{
    std::vector<std::string> roles;
    if (!owned_by(s, roles))
        return false;
    const bool cascade = !s.options.empty();
    const auto owned = [&](const std::string& o) { return std::find(roles.begin(), roles.end(), o) != roles.end(); };
    // Their privileges first, then what they own: views, tables, sequences, schemas.
    for (const privilege_desc& pd : std::vector<privilege_desc>(m_cur->all_privileges()))
        if (owned(pd.grantee))
        {
            std::string owner;
            if (const relation_desc* r = m_cur->relation(pd.object))
                owner = r->owner;
            else if (const schema_desc* sc = m_cur->schema(pd.object))
                owner = sc->owner;
            else
                owner = std::string(bootstrap_role);
            std::vector<privilege_desc> items;
            for (const privilege_desc* x : m_cur->privileges(pd.object))
                if (x->grantee != pd.grantee)
                    items.push_back(*x);
            std::sort(items.begin(), items.end(), [](const auto& a, const auto& b) { return a.order < b.order; });
            write_acl(pd.object, owner, std::move(items));
        }
    // Their rights on the databases, as Postgres' DROP OWNED takes them from the shared objects too.
    if (m_g)
        for (const database_desc& d : std::vector<database_desc>(m_g->databases()))
        {
            std::vector<privilege_desc> items;
            bool held = false;
            for (const privilege_desc* x : m_g->privileges(d.id))
            {
                if (owned(x->grantee))
                    held = true;
                else
                    items.push_back(*x);
            }
            if (!held)
                continue;
            std::sort(items.begin(), items.end(), [](const auto& a, const auto& b) { return a.order < b.order; });
            write_acl(d.id, d.owner, std::move(items), true);
        }
    for (const relation_desc::kind k : {relation_desc::kind::view, relation_desc::kind::materialized_view,
                                        relation_desc::kind::partitioned, relation_desc::kind::table,
                                        relation_desc::kind::sequence})
    {
        std::vector<ast::qname> names;
        for (const auto& r : m_cur->relations())
            if (r->k == k && owned(r->owner))
            {
                ast::qname q;
                q.parts = {schema_of(r->schema), r->name};
                names.push_back(q);
            }
        if (names.empty())
            continue;
        ast::drop_statement d;
        d.object = k == relation_desc::kind::view                ? "view"
                   : k == relation_desc::kind::materialized_view ? "materialized view"
                   : k == relation_desc::kind::table || k == relation_desc::kind::partitioned ? "table"
                                                                 : "sequence";
        d.names = std::move(names);
        d.if_exists = true;
        d.cascade = cascade;
        if (!drop(d))
            return false;
        m_out.notices.erase(std::remove_if(m_out.notices.begin(), m_out.notices.end(),
                                           [](const std::string& n) { return n.find("does not exist, skipping") != std::string::npos; }),
                            m_out.notices.end());
    }
    // Operators before the functions and types they stand on.
    {
        std::vector<catalog_change> ch;
        for (const operator_desc& o : m_cur->operators())
            if (owned(o.owner))
            {
                for (const operator_desc& x : m_cur->operators())
                    if (!owned(x.owner) && (x.commutator == o.id || x.negator == o.id))
                    {
                        operator_desc k = x;
                        k.commutator = k.commutator == o.id ? 0 : k.commutator;
                        k.negator = k.negator == o.id ? 0 : k.negator;
                        catalog::put_operator(k, ch);
                    }
                catalog::drop_operator(o.id, ch);
            }
        if (!ch.empty())
            apply(std::move(ch));
    }
    // Domains before the types they may stand on, both before their schemas.
    for (const char* what : {"domain", "type"})
    {
        std::vector<ast::qname> names;
        const auto take = [&](oid schema, const std::string& name) {
            ast::qname q;
            q.parts = {schema_of(schema), name};
            names.push_back(q);
        };
        if (what[0] == 'd')
        {
            for (const domain_desc& d : m_cur->domains())
                if (owned(d.owner))
                    take(d.schema, d.name);
        }
        else
        {
            for (const enum_desc& e : m_cur->enums())
                if (owned(e.owner))
                    take(e.schema, e.name);
            for (const range_desc& r : m_cur->ranges())
                if (owned(r.owner))
                    take(r.schema, r.name);
            for (const auto& r : m_cur->relations())
                if (r->k == relation_desc::kind::composite && owned(r->owner))
                    take(r->schema, r->name);
        }
        if (names.empty())
            continue;
        ast::drop_statement d;
        d.object = what;
        d.names = std::move(names);
        d.if_exists = true;
        d.cascade = cascade;
        if (!drop(d))
            return false;
    }
    std::vector<ast::qname> schemas;
    for (const schema_desc& sc : m_cur->schemas())
        if (owned(sc.owner))
        {
            ast::qname q;
            q.parts = {sc.name};
            schemas.push_back(q);
        }
    if (!schemas.empty())
    {
        ast::drop_statement d;
        d.object = "schema";
        d.names = std::move(schemas);
        d.cascade = cascade;
        if (!drop(d))
            return false;
    }
    m_out.tag = "DROP OWNED";
    m_out.view = m_cur;
    return true;
}

bool ddl::reassign_owned(const ast::role_statement& s)
{
    std::vector<std::string> roles;
    if (!owned_by(s, roles))
        return false;
    std::string to;
    if (!role_name(s.to, to, false))
        return false;
    const principal p = who();
    if (!p.superuser && !p.has(to))
        return fail("42501", "permission denied to reassign objects\nDETAIL:  Only roles with privileges of role \"" +
                                 to + "\" may reassign objects to it.");
    const auto owned = [&](const std::string& o) { return std::find(roles.begin(), roles.end(), o) != roles.end(); };
    for (const auto& r : std::vector<std::shared_ptr<const relation_desc>>(m_cur->relations()))
        if (owned(r->owner))
        {
            move_acl(r->id, r->owner, to);
            relation_desc c = *r;
            c.owner = to;
            put(c);
        }
    for (const schema_desc& sc : std::vector<schema_desc>(m_cur->schemas()))
        if (owned(sc.owner))
        {
            move_acl(sc.id, sc.owner, to);
            schema_desc d = sc;
            d.owner = to;
            std::vector<catalog_change> ch;
            catalog::put_schema(d, ch);
            apply(std::move(ch));
        }
    for (const enum_desc& e : std::vector<enum_desc>(m_cur->enums()))
        if (owned(e.owner))
        {
            enum_desc d = e;
            d.owner = to;
            std::vector<catalog_change> ch;
            catalog::put_enum(d, ch);
            apply(std::move(ch));
        }
    for (const domain_desc& dd : std::vector<domain_desc>(m_cur->domains()))
        if (owned(dd.owner))
        {
            domain_desc d = dd;
            d.owner = to;
            std::vector<catalog_change> ch;
            catalog::put_domain(d, ch);
            apply(std::move(ch));
        }
    // The databases they own, as Postgres' REASSIGN OWNED moves shared objects.
    if (m_g)
        for (const database_desc& db : std::vector<database_desc>(m_g->databases()))
            if (owned(db.owner))
            {
                move_acl(db.id, db.owner, to, true);
                database_desc d = db;
                d.owner = to;
                std::vector<catalog_change> ch;
                catalog::put_database(d, ch);
                apply_global(std::move(ch));
            }
    m_out.tag = "REASSIGN OWNED";
    m_out.view = m_cur;
    return true;
}

std::string ddl::shown_name(const relation_desc& r) const
{
    return m_cur->resolve(r.name, m_cx.search_path) == m_cur->relation(r.id) ? r.name : schema_of(r.schema) + "." + r.name;
}

std::string ddl::schema_of(oid id) const
{
    const schema_desc* s = m_cur->schema(id);
    return s ? s->name : std::string();
}

bool ddl::run(const ast::statement& s)
{
    switch (s.kind)
    {
    case ast::stmt_kind::create_table: return create_table(static_cast<const ast::create_table_statement&>(s));
    case ast::stmt_kind::create_index: return create_index(static_cast<const ast::create_index_statement&>(s));
    case ast::stmt_kind::create_sequence: return create_sequence(static_cast<const ast::create_sequence_statement&>(s));
    case ast::stmt_kind::create_view: return create_view(static_cast<const ast::create_view_statement&>(s));
    case ast::stmt_kind::create_schema: return create_schema(static_cast<const ast::create_schema_statement&>(s));
    case ast::stmt_kind::create_extension:
        return create_extension(static_cast<const ast::create_extension_statement&>(s));
    case ast::stmt_kind::publication: return publication(static_cast<const ast::publication_statement&>(s));
    case ast::stmt_kind::create_type: return create_type(static_cast<const ast::create_type_statement&>(s));
    case ast::stmt_kind::create_domain: return create_domain(static_cast<const ast::create_domain_statement&>(s));
    case ast::stmt_kind::alter_domain: return alter_domain(static_cast<const ast::alter_domain_statement&>(s));
    case ast::stmt_kind::alter_type: return alter_type(static_cast<const ast::alter_type_statement&>(s));
    case ast::stmt_kind::alter_table:
    {
        const auto& a = static_cast<const ast::alter_table_statement&>(s);
        // ALTER TYPE's refusals point at nothing, as AlterTable's for a type.
        const bool ok = alter_table(a);
        if (!ok && a.obj == ast::alter_table_statement::object::type)
            m_err.position = 0;
        return ok;
    }
    case ast::stmt_kind::alter_sequence: return alter_sequence(static_cast<const ast::alter_sequence_statement&>(s));
    case ast::stmt_kind::alter_rename: return alter_rename(static_cast<const ast::alter_rename_statement&>(s));
    case ast::stmt_kind::drop: return drop(static_cast<const ast::drop_statement&>(s));
    case ast::stmt_kind::create_collation:
        return create_collation(static_cast<const ast::create_collation_statement&>(s));
    case ast::stmt_kind::create_operator: return create_operator(static_cast<const ast::create_operator_statement&>(s));
    case ast::stmt_kind::create_cast: return create_cast(static_cast<const ast::create_cast_statement&>(s));
    case ast::stmt_kind::create_opclass: return create_opclass(static_cast<const ast::create_opclass_statement&>(s));
    case ast::stmt_kind::create_function: return create_function(static_cast<const ast::create_function_statement&>(s));
    case ast::stmt_kind::create_trigger: return create_trigger(static_cast<const ast::create_trigger_statement&>(s));
    case ast::stmt_kind::policy: return policy(static_cast<const ast::policy_statement&>(s));
    case ast::stmt_kind::alter_function: return alter_function(static_cast<const ast::alter_function_statement&>(s));
    case ast::stmt_kind::truncate: return truncate(static_cast<const ast::truncate_statement&>(s));
    case ast::stmt_kind::vacuum:
    {
        const auto& v = static_cast<const ast::vacuum_statement&>(s);
        return v.cmd == ast::vacuum_statement::command::reindex ? reindex(v) : vacuum_full(v);
    }
    case ast::stmt_kind::refresh_matview: return refresh(static_cast<const ast::refresh_statement&>(s));
    case ast::stmt_kind::comment: return comment(static_cast<const ast::comment_statement&>(s));
    case ast::stmt_kind::grant: return grant(static_cast<const ast::grant_statement&>(s));
    case ast::stmt_kind::grant_role: return grant_role(static_cast<const ast::grant_role_statement&>(s));
    case ast::stmt_kind::role: return role_statement(static_cast<const ast::role_statement&>(s));
    default: return fail("XX000", "not a DDL statement");
    }
}

}   // namespace

catalog_view::role_refs role_refs_in(const catalog_view& v)
{
    return counted_refs(v);
}

bool is_ddl(ast::stmt_kind k)
{
    switch (k)
    {
    case ast::stmt_kind::create_table:
    case ast::stmt_kind::create_index:
    case ast::stmt_kind::create_sequence:
    case ast::stmt_kind::create_view:
    case ast::stmt_kind::create_schema:
    case ast::stmt_kind::create_extension:
    case ast::stmt_kind::publication:
    case ast::stmt_kind::create_type:
    case ast::stmt_kind::alter_type:
    case ast::stmt_kind::create_domain:
    case ast::stmt_kind::create_collation:
    case ast::stmt_kind::create_operator:
    case ast::stmt_kind::create_cast:
    case ast::stmt_kind::create_opclass:
    case ast::stmt_kind::alter_domain:
    case ast::stmt_kind::alter_table:
    case ast::stmt_kind::alter_sequence:
    case ast::stmt_kind::alter_rename:
    case ast::stmt_kind::drop:
    case ast::stmt_kind::create_function:
    case ast::stmt_kind::create_trigger:
    case ast::stmt_kind::policy:
    case ast::stmt_kind::alter_function:
    case ast::stmt_kind::truncate:
    case ast::stmt_kind::refresh_matview:
    case ast::stmt_kind::comment:
    case ast::stmt_kind::grant:
    case ast::stmt_kind::grant_role:
    case ast::stmt_kind::role: return true;
    default: return false;
    }
}

std::string ddl_command(const ast::statement& s)
{
    const auto upper = [](std::string w) {
        for (char& c : w)
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return w;
    };
    switch (s.kind)
    {
    case ast::stmt_kind::create_table: return "CREATE TABLE";
    case ast::stmt_kind::vacuum:
    {
        using cmd = ast::vacuum_statement::command;
        const auto c = static_cast<const ast::vacuum_statement&>(s).cmd;
        return c == cmd::repack ? "REPACK" : c == cmd::cluster ? "CLUSTER" : c == cmd::reindex ? "REINDEX" : "VACUUM";
    }
    case ast::stmt_kind::create_index: return "CREATE INDEX";
    case ast::stmt_kind::create_sequence: return "CREATE SEQUENCE";
    case ast::stmt_kind::create_view:
        return static_cast<const ast::create_view_statement&>(s).materialized ? "CREATE MATERIALIZED VIEW" : "CREATE VIEW";
    case ast::stmt_kind::create_schema: return "CREATE SCHEMA";
    case ast::stmt_kind::create_extension: return "CREATE EXTENSION";
    case ast::stmt_kind::publication:
        return static_cast<const ast::publication_statement&>(s).a == ast::publication_statement::act::create
                   ? "CREATE PUBLICATION" : "ALTER PUBLICATION";
    case ast::stmt_kind::create_type: return "CREATE TYPE";
    case ast::stmt_kind::alter_type: return "ALTER TYPE";
    case ast::stmt_kind::create_domain: return "CREATE DOMAIN";
    case ast::stmt_kind::create_collation: return "CREATE COLLATION";
    case ast::stmt_kind::create_operator: return "CREATE OPERATOR";
    case ast::stmt_kind::create_cast: return "CREATE CAST";
    case ast::stmt_kind::create_opclass: return "CREATE OPERATOR CLASS";
    case ast::stmt_kind::create_function:
        return static_cast<const ast::create_function_statement&>(s).procedure ? "CREATE PROCEDURE" : "CREATE FUNCTION";
    case ast::stmt_kind::create_trigger: return "CREATE TRIGGER";
    case ast::stmt_kind::policy:
        return static_cast<const ast::policy_statement&>(s).create ? "CREATE POLICY" : "ALTER POLICY";
    case ast::stmt_kind::alter_function:
        return static_cast<const ast::alter_function_statement&>(s).procedure ? "ALTER PROCEDURE" : "ALTER FUNCTION";
    case ast::stmt_kind::alter_domain: return "ALTER DOMAIN";
    case ast::stmt_kind::alter_table:
        switch (static_cast<const ast::alter_table_statement&>(s).obj)
        {
        case ast::alter_table_statement::object::index: return "ALTER INDEX";
        case ast::alter_table_statement::object::view: return "ALTER VIEW";
        case ast::alter_table_statement::object::materialized_view: return "ALTER MATERIALIZED VIEW";
        case ast::alter_table_statement::object::sequence: return "ALTER SEQUENCE";
        case ast::alter_table_statement::object::foreign_table: return "ALTER FOREIGN TABLE";
        case ast::alter_table_statement::object::type: return "ALTER TYPE";
        default: return "ALTER TABLE";
        }
    case ast::stmt_kind::alter_sequence: return "ALTER SEQUENCE";
    case ast::stmt_kind::alter_rename: return "ALTER " + upper(static_cast<const ast::alter_rename_statement&>(s).object);
    case ast::stmt_kind::drop: return "DROP " + upper(static_cast<const ast::drop_statement&>(s).object);
    case ast::stmt_kind::truncate: return "TRUNCATE TABLE";
    case ast::stmt_kind::refresh_matview: return "REFRESH MATERIALIZED VIEW";
    case ast::stmt_kind::comment: return "COMMENT";
    case ast::stmt_kind::grant: return static_cast<const ast::grant_statement&>(s).grant ? "GRANT" : "REVOKE";
    case ast::stmt_kind::grant_role:
        return static_cast<const ast::grant_role_statement&>(s).grant ? "GRANT ROLE" : "REVOKE ROLE";
    case ast::stmt_kind::role:
        switch (static_cast<const ast::role_statement&>(s).t)
        {
        case ast::role_statement::type::create: return "CREATE ROLE";
        case ast::role_statement::type::alter: return "ALTER ROLE";
        case ast::role_statement::type::drop: return "DROP ROLE";
        case ast::role_statement::type::drop_owned: return "DROP OWNED";
        case ast::role_statement::type::reassign_owned: return "REASSIGN OWNED";
        }
        return "ALTER ROLE";
    default: return "DDL";
    }
}

bool execute_ddl(const ast::statement& s, const bind_context& cx, ddl_env& env, ddl_effect& out, bind_error& err)
{
    out = ddl_effect{};
    // CREATE SCHEMA's elements find names in the new schema first, as Postgres puts it at the front of their path.
    bind_context schema_first;
    const bind_context* use = &cx;
    if (s.kind == ast::stmt_kind::create_schema)
        if (const auto& cs = static_cast<const ast::create_schema_statement&>(s); !cs.elements.empty())
        {
            schema_first = cx;
            schema_first.search_path.insert(schema_first.search_path.begin(), cs.name.empty() ? cs.authorization : cs.name);
            use = &schema_first;
        }
    ddl d(*use, env, out, err);
    if (!d.run(s))
        return false;
    if (s.kind == ast::stmt_kind::create_table || s.kind == ast::stmt_kind::alter_table ||
        s.kind == ast::stmt_kind::drop)
        d.sync_fk_clones();
    const auto unapplied = [&] {
        err = bind_error{"XX000", "a catalog change of the statement does not apply to the catalog", "", "", 0};
        return false;
    };
    if (d.unapplied())
        return unapplied();
    // reportDependentObjects: what a DROP ... CASCADE took along in one notice, each object a line of its DETAIL.
    const std::string_view cascades = "drop cascades to ";
    std::vector<std::string> took;
    std::erase_if(out.notices, [&](const std::string& n) {
        if (!n.starts_with(cascades))
            return false;
        took.push_back(n);
        return true;
    });
    if (took.size() == 1)
        out.notices.push_back(took[0]);
    else if (took.size() > 1)
    {
        std::string n = std::string(cascades) + std::to_string(took.size()) + " other objects\nDETAIL:  ";
        for (size_t i = 0; i < took.size(); ++i)
            n += (i ? "\n" : "") + took[i];
        out.notices.push_back(std::move(n));
    }
    // The statement's own view borrows the caller's catalog until it changes: the caller gets one it owns.
    if (!out.view || out.view.get() == cx.catalog)
        out.view = catalog::with(*cx.catalog, out.changes);
    if (!out.view)
        return unapplied();
    return true;
}

}   // namespace socketley::sql::db
