// runtime/sql/db_ddl: DDL into the catalog as Postgres names and refuses it -- serial and identity with their owned
// sequences, constraints and their indexes, a table without a primary key, CREATE INDEX to fill, views and what
// depends on them, DROP with and without CASCADE, ALTER's metadata-only changes and its refusals, TRUNCATE's new trees.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

#include "runtime/sql/db_ddl.h"

namespace db = socketley::sql::db;
namespace ast = socketley::sql::ast;

namespace
{

struct env final : db::ddl_env
{
    db::tree_id next{1};
    db::tree_id create_tree() override { return next++; }
    db::oid new_oid() override { return db::first_user_oid + next++; }
};

struct fixture
{
    std::shared_ptr<const db::catalog_view> view;
    env e;
    db::ddl_effect last;

    fixture()
    {
        std::vector<db::catalog_change> ch;
        db::catalog::initial(ch);
        db::catalog_view empty;
        view = db::catalog::with(empty, ch);
    }

    // `sql` run; false with its SQLSTATE in `state`.
    bool run(const std::string& sql, std::string* state = nullptr)
    {
        std::vector<ast::statement_ptr> stmts;
        ast::parse_error pe;
        REQUIRE_MESSAGE(ast::parse(sql, stmts, pe), pe.message);
        REQUIRE(stmts.size() == 1);
        db::bind_context cx;
        cx.catalog = view.get();
        cx.user = "app";
        cx.superuser = true;
        db::bind_error err;
        if (!db::is_ddl(stmts[0]->kind) || !db::execute_ddl(*stmts[0], cx, e, last, err))
        {
            if (state)
                *state = err.sqlstate;
            MESSAGE(sql << " -> " << err.sqlstate << " " << err.message);
            return false;
        }
        view = last.view;
        return true;
    }
    std::string refused(const std::string& sql)
    {
        std::string st;
        CHECK_FALSE(run(sql, &st));
        return st;
    }
    const db::relation_desc* rel(const std::string& name) const { return view->resolve(name, {"public"}); }
    const db::constraint_desc* constraint(const db::relation_desc& r, const std::string& name) const
    {
        for (const auto& c : r.constraints)
            if (c.name == name)
                return &c;
        return nullptr;
    }
};

}   // namespace

TEST_CASE("CREATE TABLE names its keys, constraints and serial's sequence as Postgres does")
{
    fixture f;
    REQUIRE(f.run("CREATE TABLE customers (id bigserial PRIMARY KEY, name text)"));
    REQUIRE(f.run("CREATE TABLE orders (id serial PRIMARY KEY, code varchar(20) NOT NULL UNIQUE, "
                  "cust bigint REFERENCES customers ON DELETE CASCADE, qty int DEFAULT 1 CHECK (qty > 0))"));
    CHECK(f.last.tag == "CREATE TABLE");
    const db::relation_desc* o = f.rel("orders");
    REQUIRE(o);
    REQUIRE(o->columns.size() == 4);
    CHECK(o->columns[0].type.oid == db::types::int4);
    CHECK(o->columns[0].not_null);
    CHECK(o->columns[0].default_sql == std::optional<std::string>("nextval('orders_id_seq'::regclass)"));
    CHECK(o->columns[1].type.typmod == 24);
    CHECK(o->columns[3].default_sql == std::optional<std::string>("1"));
    // The primary key is the table's own tree; the unique key has one of its own.
    const db::index_desc* pk = o->primary();
    REQUIRE(pk);
    CHECK(pk->name == "orders_pkey");
    CHECK(pk->tree == o->tree);
    CHECK_FALSE(o->hidden_key);
    REQUIRE(o->indexes.size() == 2);
    CHECK(o->indexes[1].name == "orders_code_key");
    CHECK(o->indexes[1].unique);
    CHECK(o->indexes[1].tree != o->tree);
    REQUIRE(f.constraint(*o, "orders_cust_fkey"));
    CHECK(f.constraint(*o, "orders_cust_fkey")->on_delete == db::fk_action::cascade);
    CHECK(f.constraint(*o, "orders_cust_fkey")->ref_relation == f.rel("customers")->id);
    REQUIRE(f.constraint(*o, "orders_qty_check"));
    CHECK(f.constraint(*o, "orders_qty_check")->check_sql == std::optional<std::string>("(qty > 0)"));
    const db::relation_desc* seq = f.rel("orders_id_seq");
    REQUIRE(seq);
    CHECK(seq->k == db::relation_desc::kind::sequence);
    REQUIRE(seq->sequence);
    CHECK(seq->sequence->owned_by_relation == o->id);
    CHECK(seq->sequence->max == INT32_MAX);
    // No primary key: a hidden row id with its own tree.
    REQUIRE(f.run("CREATE TABLE notes (body text)"));
    CHECK(f.rel("notes")->hidden_key);
    CHECK(f.rel("notes")->rowid_state != 0);

    CHECK(f.refused("CREATE TABLE orders (x int)") == "42P07");
    REQUIRE(f.run("CREATE TABLE IF NOT EXISTS orders (x int)"));
    CHECK(f.last.notices == std::vector<std::string>{"relation \"orders\" already exists, skipping"});
    CHECK(f.refused("CREATE TABLE bad (a int PRIMARY KEY, b int PRIMARY KEY)") == "42P16");
    CHECK(f.refused("CREATE TABLE bad (a int REFERENCES notes)") == "42830");
    CHECK(f.refused("CREATE TABLE bad (a int, a text)") == "42701");
    CHECK(f.refused("CREATE TABLE bad (a nosuchtype)") == "42704");
    CHECK(f.refused("CREATE TABLE bad (a int CHECK (b > 0))") == "42703");
    CHECK_FALSE(f.rel("bad"));
}

TEST_CASE("an identity column, CREATE INDEX to fill, and a sequence's own options")
{
    fixture f;
    REQUIRE(f.run("CREATE TABLE t (id int GENERATED ALWAYS AS IDENTITY (START WITH 100) PRIMARY KEY, x int, y text)"));
    const db::relation_desc* t = f.rel("t");
    CHECK(t->columns[0].ident == db::column_desc::identity::always);
    REQUIRE(f.rel("t_id_seq"));
    CHECK(f.rel("t_id_seq")->sequence->start == 100);
    REQUIRE(f.run("CREATE INDEX ON t (x DESC, y)"));
    const db::relation_desc* t2 = f.rel("t");
    REQUIRE(t2->indexes.size() == 2);
    CHECK(t2->indexes[1].name == "t_x_y_idx");
    CHECK(t2->indexes[1].desc == std::vector<bool>{true, false});
    REQUIRE(f.last.fills.size() == 1);
    CHECK(f.last.fills[0].index == t2->indexes[1].id);
    REQUIRE(f.run("CREATE UNIQUE INDEX t_y ON t (lower(y)) WHERE x > 0"));
    CHECK(f.rel("t")->indexes[2].columns == std::vector<int16_t>{0});
    CHECK(f.rel("t")->indexes[2].exprs[0] == "lower(y)");
    CHECK(f.refused("CREATE INDEX t_y ON t (x)") == "42P07");

    REQUIRE(f.run("CREATE SEQUENCE down INCREMENT BY -1"));
    CHECK(f.rel("down")->sequence->max == -1);
    CHECK(f.rel("down")->sequence->start == -1);
    CHECK(f.refused("CREATE SEQUENCE bad MINVALUE 10 MAXVALUE 5") == "22023");
    REQUIRE(f.run("ALTER SEQUENCE down RESTART WITH -5"));
    REQUIRE(f.last.sequence_sets.size() == 1);
    CHECK(f.last.sequence_sets[0].second == -5);
}

TEST_CASE("DROP refuses what others depend on unless CASCADE, which takes them along")
{
    fixture f;
    REQUIRE(f.run("CREATE TABLE parent (id int PRIMARY KEY, v int)"));
    REQUIRE(f.run("CREATE TABLE child (id serial PRIMARY KEY, p int REFERENCES parent)"));
    REQUIRE(f.run("CREATE VIEW pv AS SELECT id, v FROM parent WHERE v > 0"));
    CHECK(f.rel("pv")->columns.size() == 2);
    CHECK(f.refused("DROP TABLE parent") == "2BP01");
    REQUIRE(f.run("DROP TABLE parent CASCADE"));
    CHECK_FALSE(f.rel("parent"));
    CHECK_FALSE(f.rel("pv"));
    REQUIRE(f.rel("child"));
    // Its primary key and the key column's not-null constraint; the foreign key went.
    CHECK(f.rel("child")->constraints.size() == 2);
    CHECK(std::none_of(f.rel("child")->constraints.begin(), f.rel("child")->constraints.end(),
                       [](const db::constraint_desc& c) { return c.k == db::constraint_desc::kind::foreign; }));
    // What CASCADE took, in one NOTICE with a DETAIL list as Postgres reports it.
    CHECK(f.last.notices.size() == 1);
    CHECK(f.last.tag == "DROP TABLE");
    // A dropped table's trees and its owned sequence go with it.
    const db::relation_desc copy = *f.rel("child");
    const db::tree_id seq_tree = f.rel("child_id_seq")->tree;
    REQUIRE(f.run("DROP TABLE child"));
    CHECK(std::count(f.last.dropped.begin(), f.last.dropped.end(), copy.tree) == 1);
    CHECK(std::count(f.last.dropped.begin(), f.last.dropped.end(), seq_tree) == 1);
    CHECK_FALSE(f.rel("child_id_seq"));
    CHECK(f.refused("DROP TABLE child") == "42P01");
    REQUIRE(f.run("DROP TABLE IF EXISTS child"));
    CHECK(f.last.notices == std::vector<std::string>{"table \"child\" does not exist, skipping"});
    REQUIRE(f.run("CREATE TABLE k (a int PRIMARY KEY, b int UNIQUE)"));
    CHECK(f.refused("DROP INDEX k_b_key") == "2BP01");
    REQUIRE(f.run("CREATE INDEX kb ON k (b)"));
    REQUIRE(f.run("DROP INDEX kb"));
    CHECK(f.rel("k")->indexes.size() == 2);
}

TEST_CASE("ALTER TABLE: constant defaults need no rewrite, others fill each row; constraints to check over the rows")
{
    fixture f;
    REQUIRE(f.run("CREATE TABLE t (id int PRIMARY KEY, name varchar(10))"));
    REQUIRE(f.run("ALTER TABLE t ADD COLUMN flag boolean DEFAULT true"));
    CHECK(f.rel("t")->columns[2].missing_text == std::optional<std::string>("t"));
    CHECK(f.last.column_fills.empty());
    REQUIRE(f.run("ALTER TABLE t ADD COLUMN at timestamptz DEFAULT now()"));
    REQUIRE(f.last.column_fills.size() == 1);
    CHECK(f.last.column_fills[0].column == "at");
    CHECK(f.last.column_fills[0].relation == f.rel("t")->id);
    REQUIRE(f.run("ALTER TABLE t ADD COLUMN must int NOT NULL"));
    REQUIRE(f.last.validations.size() == 1);
    CHECK(f.last.validations[0].k == db::ddl_effect::validation::kind::not_null);
    CHECK(f.last.validations[0].table->id == f.rel("t")->id);
    REQUIRE(f.run("ALTER TABLE t ALTER COLUMN name TYPE varchar(20)"));
    CHECK(f.rel("t")->columns[1].type.typmod == 24);
    // A change of the stored values moves the rows through a hidden copy of the table, which keeps its primary key.
    REQUIRE(f.run("ALTER TABLE t ADD COLUMN code int"));
    REQUIRE(f.run("ALTER TABLE t ALTER COLUMN code TYPE text"));
    REQUIRE(f.last.conversions.size() == 1);
    CHECK(f.rel("t")->column("code")->type.oid == db::types::text);
    CHECK(f.last.conversions[0].using_sql.size() == 1);
    REQUIRE(f.run("ALTER TABLE t ADD CONSTRAINT pos CHECK (must > 0)"));
    CHECK(f.last.validations.size() == 1);
    REQUIRE(f.run("ALTER TABLE t ADD CONSTRAINT nn CHECK (must > 0) NOT VALID"));
    CHECK(f.last.validations.empty());
    REQUIRE(f.run("ALTER TABLE t ADD UNIQUE (name)"));
    CHECK(f.last.fills.size() == 1);
    REQUIRE(f.run("ALTER TABLE t RENAME COLUMN name TO title"));
    REQUIRE(f.rel("t")->column("title"));
    REQUIRE(f.run("ALTER TABLE t DROP COLUMN title"));
    CHECK_FALSE(f.rel("t")->column("title"));
    CHECK(f.rel("t")->columns[1].dropped);
    CHECK(f.rel("t")->indexes.size() == 1);   // the unique key over it went with it
    CHECK(f.refused("ALTER TABLE t ALTER COLUMN id DROP NOT NULL") == "42P16");
    REQUIRE(f.run("ALTER TABLE t RENAME TO u"));
    REQUIRE(f.rel("u"));
    CHECK_FALSE(f.rel("t"));
}

TEST_CASE("TRUNCATE gives new trees, refuses a referenced table, and CREATE SCHEMA's elements go inside it")
{
    fixture f;
    REQUIRE(f.run("CREATE TABLE a (id serial PRIMARY KEY, v int UNIQUE)"));
    REQUIRE(f.run("CREATE TABLE b (id int PRIMARY KEY, a int REFERENCES a)"));
    const db::relation_desc before = *f.rel("a");
    CHECK(f.refused("TRUNCATE a") == "0A000");
    REQUIRE(f.run("TRUNCATE a, b RESTART IDENTITY"));
    const db::relation_desc* after = f.rel("a");
    CHECK(after->tree != before.tree);
    CHECK(after->primary()->tree == after->tree);
    CHECK(after->indexes[1].tree != before.indexes[1].tree);
    CHECK(std::count(f.last.dropped.begin(), f.last.dropped.end(), before.tree) == 1);
    CHECK(f.last.sequence_sets.size() == 1);

    REQUIRE(f.run("CREATE SCHEMA app CREATE TABLE x (id int PRIMARY KEY)"));
    const db::schema_desc* s = f.view->schema("app");
    REQUIRE(s);
    REQUIRE(f.view->relation(s->id, "x"));
    CHECK_FALSE(f.rel("x"));
    CHECK(f.refused("DROP SCHEMA app") == "2BP01");
    REQUIRE(f.run("DROP SCHEMA app CASCADE"));
    CHECK_FALSE(f.view->schema("app"));
    REQUIRE(f.run("COMMENT ON TABLE b IS 'the b table'"));
    CHECK(f.view->comments(f.rel("b")->id).size() == 1);
}
