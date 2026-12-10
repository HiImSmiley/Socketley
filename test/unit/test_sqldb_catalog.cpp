// runtime/sql/db_catalog: descriptors written as catalog rows through the store and read back whole into a view per
// state; names resolved by the search path; a transaction's own DDL seen through with(); a damaged row refused.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "runtime/sql/db_catalog.h"
#include "runtime/sql/db_storage.h"

namespace db = socketley::sql::db;
namespace fs = std::filesystem;

namespace
{

struct fixture
{
    std::string dir;
    std::unique_ptr<db::disk_store> s;
    fixture()
    {
        char t[] = "/tmp/sqldb-cat-XXXXXX";
        dir = ::mkdtemp(t);
        s = std::make_unique<db::disk_store>();
        db::disk_store::options o;
        o.dir = dir + "/db";
        std::string why;
        REQUIRE_MESSAGE(s->open(o, nullptr, why), why);
    }
    ~fixture()
    {
        s.reset();
        fs::remove_all(dir);
    }
    void write(const std::vector<db::catalog_change>& ch)
    {
        db::commit c;
        for (const auto& x : ch)
            c.changes.push_back({db::catalog_tree, x.key, x.row});
        std::vector<db::commit> v{std::move(c)};
        bool ok = false;
        s->commit(std::move(v), [&](bool r, std::vector<uint64_t>) { ok = r; });
        REQUIRE(ok);
    }
    std::shared_ptr<const db::catalog_view> view(db::catalog& cat)
    {
        db::snapshot at = s->latest();
        std::shared_ptr<const db::catalog_view> v;
        for (int i = 0; i < 100; ++i)
        {
            const db::step st = cat.view_at(at, v, [] {});
            if (st == db::step::row)
                return v;
            REQUIRE(st == db::step::wait);
        }
        FAIL("the view never came");
        return nullptr;
    }
};

db::relation_desc users_table(db::catalog& cat)
{
    db::relation_desc r;
    r.id = cat.new_oid();
    r.tree = db::catalog::tree_of(r.id);
    r.name = "users";
    r.owner = "app";
    db::column_desc id;
    id.name = "id";
    id.attnum = 1;
    id.type = {db::types::int8, -1};
    id.not_null = true;
    id.ident = db::column_desc::identity::by_default;
    db::column_desc email;
    email.name = "email";
    email.attnum = 2;
    email.type = {db::types::varchar, 255 + 4};
    email.default_sql = "''::character varying";
    email.missing_text = "";
    db::column_desc gone;
    gone.name = "........pg.dropped.3........";
    gone.attnum = 3;
    gone.dropped = true;
    r.columns = {id, email, gone};
    db::index_desc pk;
    pk.id = cat.new_oid();
    pk.name = "users_pkey";
    pk.tree = r.tree;
    pk.columns = {1};
    pk.desc = {false};
    pk.unique = pk.primary = true;
    db::index_desc em;
    em.id = cat.new_oid();
    em.name = "users_lower_email";
    em.tree = db::catalog::tree_of(em.id);
    em.columns = {0};
    em.exprs = {"lower((email)::text)"};
    em.desc = {true};
    em.opclass = {"text_pattern_ops"};
    em.unique = true;
    em.where_sql = "email <> ''";
    r.indexes = {pk, em};
    db::constraint_desc c;
    c.id = cat.new_oid();
    c.name = "users_email_check";
    c.k = db::constraint_desc::kind::check;
    c.columns = {2};
    c.check_sql = "length(email) > 3";
    db::constraint_desc fk;
    fk.id = cat.new_oid();
    fk.name = "users_org_fk";
    fk.k = db::constraint_desc::kind::foreign;
    fk.columns = {1};
    fk.ref_relation = 99999;
    fk.ref_columns = {1};
    fk.on_delete = db::fk_action::cascade;
    fk.deferrable = fk.initially_deferred = true;
    r.constraints = {c, fk};
    r.rows = -1;
    return r;
}

}   // namespace

TEST_CASE("descriptors go into catalog rows and come back whole in the view of the state that has them")
{
    fixture f;
    db::catalog cat(*f.s);
    std::vector<db::catalog_change> ch;
    db::catalog::initial(ch);
    const db::relation_desc u = users_table(cat);
    db::catalog::put_relation(u, ch);
    db::catalog::put_enum({cat.new_oid(), 777, db::public_namespace, "mood", {"sad", "ok", "happy"}, {}, "app"}, ch);
    db::catalog::put_comment({u.id, 2, "the address"}, ch);
    db::catalog::put_privilege({u.id, "reader", "app", 1, 0, 1}, ch);
    db::role_desc role;
    role.id = cat.new_oid();
    role.name = "reader";
    role.login = true;
    role.password = "SCRAM-SHA-256$4096:c2FsdA==$a:b";
    role.members.push_back({"bob", "app", true, false, true});
    db::catalog::put_role(role, ch);
    f.write(ch);
    const auto v = f.view(cat);
    REQUIRE(v);
    CHECK(v->schemas().size() == 3);
    const db::relation_desc* r = v->resolve("users", {"public"});
    REQUIRE(r);
    CHECK(r->id == u.id);
    CHECK(r->columns.size() == 3);
    CHECK(r->column("email")->type.typmod == 259);
    CHECK(*r->column("email")->default_sql == "''::character varying");
    CHECK(r->column("........pg.dropped.3........") == nullptr);   // dropped columns are not found by name
    CHECK(r->column("id")->ident == db::column_desc::identity::by_default);
    REQUIRE(r->primary());
    CHECK(r->primary()->name == "users_pkey");
    CHECK(r->indexes[1].exprs == std::vector<std::string>{"lower((email)::text)"});
    CHECK(r->indexes[1].desc == std::vector<bool>{true});
    CHECK(*r->indexes[1].where_sql == "email <> ''");
    CHECK(r->constraints[1].on_delete == db::fk_action::cascade);
    CHECK(r->constraints[1].initially_deferred);
    CHECK(r->rows == -1);
    CHECK(v->by_tree(u.tree) == r);
    CHECK(v->referencing(99999).size() == 1);
    CHECK(v->enum_type(db::public_namespace, "mood")->labels.back() == "happy");
    CHECK(v->enum_type(db::public_namespace, "mood")->array_id == 777);
    CHECK(r->indexes[1].opclass == std::vector<std::string>{"text_pattern_ops"});
    CHECK(r->column("email")->missing_text == std::string());
    CHECK(v->comments(u.id).front()->text == "the address");
    CHECK(v->privileges(u.id).front()->grantee == "reader");
    CHECK(v->privileges(u.id).front()->grantor == "app");
    CHECK(v->privileges(u.id).front()->grant_options == 0);
    const db::role_desc* back = v->role("reader");
    REQUIRE(back);
    CHECK(back->id == role.id);
    CHECK(back->login);
    CHECK(!back->superuser);
    CHECK(back->password == role.password);
    REQUIRE(back->members.size() == 1);
    CHECK(back->members[0].name == "bob");
    CHECK(back->members[0].admin);
    CHECK(!back->members[0].inherit);
    CHECK(v->next_oid() > u.id);
    // The same state is one view, shared.
    CHECK(f.view(cat) == v);
}

TEST_CASE("names resolve by the search path with pg_catalog first unless the path names it")
{
    fixture f;
    db::catalog cat(*f.s);
    std::vector<db::catalog_change> ch;
    db::catalog::initial(ch);
    db::relation_desc a = users_table(cat);
    db::relation_desc b = users_table(cat);
    b.schema = db::pg_catalog_namespace;
    b.name = "pg_class";
    db::relation_desc c = users_table(cat);
    c.name = "pg_class";   // a user table shadowed by pg_catalog's
    db::catalog::put_relation(a, ch);
    db::catalog::put_relation(b, ch);
    db::catalog::put_relation(c, ch);
    db::catalog::put_schema({20000, "app", "app"}, ch);
    f.write(ch);
    const auto v = f.view(cat);
    CHECK(v->resolve("users", {"app", "public"})->id == a.id);
    CHECK(v->resolve("pg_class", {"public"})->id == b.id);
    CHECK(v->resolve("pg_class", {"public", "pg_catalog"})->id == c.id);
    CHECK(v->resolve("nothing", {"public"}) == nullptr);
}

TEST_CASE("a transaction's own DDL through with(), and a committed drop in the next state's view")
{
    fixture f;
    db::catalog cat(*f.s);
    std::vector<db::catalog_change> ch;
    db::catalog::initial(ch);
    db::relation_desc u = users_table(cat);
    db::catalog::put_relation(u, ch);
    f.write(ch);
    const auto v1 = f.view(cat);
    std::vector<db::catalog_change> mine;
    db::relation_desc t = users_table(cat);
    t.name = "orders";
    db::catalog::put_relation(t, mine);
    db::catalog::drop_relation(u, mine);
    const auto mine_view = db::catalog::with(*v1, mine);
    REQUIRE(mine_view);
    CHECK(mine_view->resolve("orders", {"public"}));
    CHECK(!mine_view->resolve("users", {"public"}));
    CHECK(v1->resolve("users", {"public"}));   // the base is unchanged
    f.write(mine);
    const auto v2 = f.view(cat);
    CHECK(v2 != v1);
    CHECK(!v2->resolve("users", {"public"}));
    CHECK(v2->resolve("orders", {"public"})->id == t.id);
}

TEST_CASE("a catalog row that does not decode is an error, not a guess")
{
    fixture f;
    db::catalog cat(*f.s);
    std::vector<db::catalog_change> ch;
    db::catalog::initial(ch);
    db::relation_desc u = users_table(cat);
    db::catalog::put_relation(u, ch);
    ch.back().row->resize(ch.back().row->size() - 3);
    f.write(ch);
    db::snapshot at = f.s->latest();
    std::shared_ptr<const db::catalog_view> v;
    db::step st = db::step::wait;
    for (int i = 0; i < 100 && st == db::step::wait; ++i)
        st = cat.view_at(at, v, [] {});
    CHECK(st == db::step::error);
}

TEST_CASE("relations stored before row format 8 get a row type of their database's own, and what uses it moves along")
{
    fixture f;
    db::catalog cat(*f.s);
    std::vector<db::catalog_change> ch;
    db::catalog::initial(ch);
    db::relation_desc old = users_table(cat);   // row_type 0: 0x80000000 + 2 * id in every database
    db::relation_desc fresh = users_table(cat);
    fresh.name = "fresh";
    fresh.row_type = db::row_type_in(7, 1);
    db::relation_desc holder = users_table(cat);
    holder.name = "holder";
    holder.row_type = db::row_type_in(7, 2);
    holder.columns[1].type = {db::row_type_of(old), -1};
    holder.columns.push_back(holder.columns[1]);
    holder.columns.back().name = "many";
    holder.columns.back().attnum = 4;
    holder.columns.back().type = {db::row_array_of(old), -1};
    db::domain_desc d;
    d.id = cat.new_oid();
    d.array_id = cat.new_oid();
    d.name = "old_row";
    d.owner = "app";
    d.base = {db::row_type_of(old), -1};
    for (const auto* r : {&old, &fresh, &holder})
        db::catalog::put_relation(*r, ch);
    db::catalog::put_domain(d, ch);
    f.write(ch);
    const auto v1 = f.view(cat);
    const db::oid legacy = db::row_type_of(*v1->relation(old.id));
    CHECK(legacy == 0x80000000u + 2 * old.id);

    std::vector<db::catalog_change> moved;
    db::catalog::own_row_types(*v1, 7, moved);
    f.write(moved);
    const auto v2 = f.view(cat);
    const db::relation_desc& o = *v2->relation(old.id);
    // Slots 1 and 2 are the database's already: the first free one.
    CHECK(o.row_type == db::row_type_in(7, 3));
    CHECK(v2->by_row_type(o.row_type) == &o);
    CHECK(!v2->by_row_type(legacy));
    CHECK(v2->relation(fresh.id)->row_type == db::row_type_in(7, 1));
    const db::relation_desc& h = *v2->relation(holder.id);
    CHECK(h.columns[1].type.oid == o.row_type);
    CHECK(h.columns[3].type.oid == o.row_type + 1);
    CHECK(h.columns[0].type.oid == db::types::int8);
    CHECK(v2->domain(d.id)->base.oid == o.row_type);

    // Once moved, nothing is left to move.
    std::vector<db::catalog_change> again;
    db::catalog::own_row_types(*v2, 7, again);
    CHECK(again.empty());
}

TEST_CASE("an enum, a domain, a range or a composite on the OID a dropped base type had takes none of its hooks")
{
    // The type OIDs come round again after 32767 types, so a later type of another kind can take a dropped one's.
    const db::type_oid id = 0x40000000u | (77u << 16) | (5u << 1);
    const auto hooks = [id] {
        auto h = std::make_shared<db::base_type_hooks>();
        h->oid = id;
        h->in = [](std::string_view, db::arena&, db::datum&, db::db_error&) { return false; };
        db::register_base_type(std::move(h));
        REQUIRE(db::base_type_of(id) != nullptr);
    };
    hooks();
    db::enum_desc e;
    e.id = id;
    e.array_id = id | 1;
    e.name = "mood";
    e.labels = {"sad", "happy"};
    db::register_enum(e);
    CHECK(db::base_type_of(id) == nullptr);
    hooks();
    db::domain_desc d;
    d.id = id;
    d.array_id = id | 1;
    d.name = "posint";
    d.base = {db::types::int4, -1};
    db::register_domain(d);
    CHECK(db::base_type_of(id) == nullptr);
    hooks();
    db::range_desc r;
    r.id = id;
    r.array_id = id | 1;
    r.multi_id = id + 2;
    r.multi_array_id = id + 3;
    r.name = "floatrange";
    r.multi_name = "floatmultirange";
    r.subtype = {db::types::float8, -1};
    db::register_range_type(r);
    CHECK(db::base_type_of(id) == nullptr);
    hooks();
    auto s = std::make_shared<db::composite_shape>();
    s->oid = id;
    s->name = "pair";
    s->names = {"a"};
    s->types = {{db::types::int4, -1}};
    s->domains = {0};
    s->attnums = {1};
    db::register_composite(std::move(s), id | 1);
    CHECK(db::base_type_of(id) == nullptr);
}
