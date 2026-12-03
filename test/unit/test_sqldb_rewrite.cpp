// What the planner rewrites before it plans (plan sqldb_P61 8.7.1's db_rewrite): views expanded into their query,
// conditions pushed into views and subqueries, EXISTS/IN and their negations turned into semi and anti joins, and
// constant expressions folded into one constant -- read off the plan's nodes, its programs and its EXPLAIN text.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

#include "runtime/sql/db_plan.h"

namespace db = socketley::sql::db;
namespace ast = socketley::sql::ast;

namespace
{

db::column_desc col(const char* name, int16_t attnum, db::type_oid t, bool not_null = false)
{
    db::column_desc c;
    c.name = name;
    c.attnum = attnum;
    c.type = {t, -1};
    c.not_null = not_null;
    return c;
}

db::index_desc index(const char* name, db::oid id, std::vector<int16_t> cols, bool primary, bool unique)
{
    db::index_desc x;
    x.id = id;
    x.name = name;
    x.tree = db::catalog::tree_of(id);
    x.columns = std::move(cols);
    x.desc.assign(x.columns.size(), false);
    x.primary = primary;
    x.unique = unique || primary;
    return x;
}

// sbtest(id pk, k, c, pad) with an index on k; customers(id pk, name); orders(id pk, cust, total) with an index on
// cust; notes(body, n) without a primary key; big_a/big_b(id pk, v) with a million rows each; dflt(id pk,
// n DEFAULT 42, CHECK (n > 0)).
struct fixture
{
    std::shared_ptr<const db::catalog_view> view;
    db::bind_context cx;

    fixture()
    {
        std::vector<db::catalog_change> ch;
        db::catalog::initial(ch);
        db::oid next = db::first_user_oid + 1;
        const auto table = [&](const char* name, std::vector<db::column_desc> cols, double rows) {
            db::relation_desc r;
            r.id = next++;
            r.tree = db::catalog::tree_of(r.id);
            r.name = name;
            r.owner = "app";
            r.columns = std::move(cols);
            r.rows = rows;
            return r;
        };
        {
            auto r = table("sbtest", {col("id", 1, db::types::int4, true), col("k", 2, db::types::int4, true),
                                      col("c", 3, db::types::text, true), col("pad", 4, db::types::text)},
                           100000);
            r.indexes.push_back(index("sbtest_pkey", next++, {1}, true, true));
            r.indexes.push_back(index("k_idx", next++, {2}, false, false));
            db::catalog::put_relation(r, ch);
        }
        {
            auto r = table("customers", {col("id", 1, db::types::int8, true), col("name", 2, db::types::text)}, 50000);
            r.indexes.push_back(index("customers_pkey", next++, {1}, true, true));
            db::catalog::put_relation(r, ch);
        }
        {
            auto r = table("orders", {col("id", 1, db::types::int8, true), col("cust", 2, db::types::int8),
                                      col("total", 3, db::types::int4)},
                           500000);
            r.indexes.push_back(index("orders_pkey", next++, {1}, true, true));
            r.indexes.push_back(index("orders_cust", next++, {2}, false, false));
            db::catalog::put_relation(r, ch);
        }
        {
            auto r = table("notes", {col("body", 1, db::types::text), col("n", 2, db::types::int4)}, 1000);
            r.hidden_key = true;
            db::catalog::put_relation(r, ch);
        }
        {
            auto r = table("tiny", {col("id", 1, db::types::int4, true), col("v", 2, db::types::int4)}, 10);
            r.indexes.push_back(index("tiny_pkey", next++, {1}, true, true));
            db::catalog::put_relation(r, ch);
        }
        for (const char* name : {"big_a", "big_b"})
        {
            auto r = table(name, {col("id", 1, db::types::int8, true), col("v", 2, db::types::int4)}, 1e6);
            r.indexes.push_back(index((std::string(name) + "_pkey").c_str(), next++, {1}, true, true));
            db::catalog::put_relation(r, ch);
        }
        {
            auto n = col("n", 2, db::types::int4);
            n.default_sql = "42";
            auto r = table("dflt", {col("id", 1, db::types::int4, true), n}, 10);
            r.indexes.push_back(index("dflt_pkey", next++, {1}, true, true));
            db::constraint_desc ck;
            ck.id = next++;
            ck.name = "dflt_n_check";
            ck.k = db::constraint_desc::kind::check;
            ck.columns = {2};
            ck.check_sql = "n > 0";
            r.constraints.push_back(ck);
            db::catalog::put_relation(r, ch);
        }
        {
            auto r = table("big_view", {col("id", 1, db::types::int8), col("v", 2, db::types::int4)}, -1);
            r.k = db::relation_desc::kind::view;
            r.view_sql = "SELECT id, v FROM big_a WHERE v > 5";
            db::catalog::put_relation(r, ch);
        }
        db::catalog_view empty;
        view = db::catalog::with(empty, ch);
        cx.catalog = view.get();
        cx.user = "app";
        cx.superuser = true;
    }

    // `sql` bound and planned; false with the error's SQLSTATE in `state`.
    bool plan(const std::string& sql, db::plan& p, std::string& state, std::vector<db::type_oid> params = {})
    {
        std::vector<ast::statement_ptr> stmts;
        ast::parse_error pe;
        REQUIRE_MESSAGE(ast::parse(sql, stmts, pe), pe.message);
        REQUIRE(stmts.size() == 1);
        db::bind_context c = cx;
        c.param_types = std::move(params);
        std::unique_ptr<db::query> q;
        db::bind_error be;
        if (!db::bind(*stmts[0], c, q, be))
        {
            state = be.sqlstate;
            MESSAGE(be.message);
            return false;
        }
        db::plan_options o;
        o.bind = &cx;
        db::plan_error err;
        if (!db::make_plan(*q, o, p, err))
        {
            state = err.sqlstate;
            MESSAGE(err.message);
            return false;
        }
        return true;
    }

    std::string explain(const std::string& sql, std::vector<db::type_oid> params = {})
    {
        db::plan p;
        std::string state;
        REQUIRE_MESSAGE(plan(sql, p, state, std::move(params)), sql);
        const std::string text = db::explain(p, false, false);
        MESSAGE(sql << "\n" << text);
        return text;
    }
};

bool has(const std::string& text, const std::string& part)
{
    return text.find(part) != std::string::npos;
}

// The first node of `k` in the tree, depth first.
const db::node* find(const db::node& n, db::node_kind k)
{
    if (n.kind == k)
        return &n;
    for (const auto& c : n.children)
        if (const db::node* x = find(*c, k))
            return x;
    return nullptr;
}

}   // namespace

TEST_CASE("a view is expanded into its query, and a condition on it goes into that query")
{
    fixture f;
    const std::string v = f.explain("SELECT id FROM big_view WHERE id = 3");
    CHECK(has(v, "Index Scan using big_a_pkey on big_a"));
    CHECK(has(v, "Index Cond: (id = 3)"));
    CHECK(has(v, "v > 5"));
}

TEST_CASE("a condition on a subquery goes in, unless a LIMIT stands in its way")
{
    fixture f;
    CHECK(has(f.explain("SELECT * FROM (SELECT id, v FROM big_a) s WHERE s.id = 7"), "Index Cond: (id = 7)"));
    CHECK_FALSE(has(f.explain("SELECT * FROM (SELECT id, v FROM big_a LIMIT 10) s WHERE s.id = 7"), "Index Cond"));
}

TEST_CASE("EXISTS and IN become semi joins, NOT EXISTS and NOT IN null-aware anti joins")
{
    fixture f;
    CHECK(has(f.explain("SELECT o.id FROM orders o WHERE EXISTS (SELECT 1 FROM customers c WHERE c.id = o.cust)"),
              "Hash Semi Join"));
    CHECK(has(f.explain("SELECT o.id FROM orders o WHERE o.cust IN (SELECT id FROM customers)"), "Hash Semi Join"));
    db::plan p;
    std::string state;
    REQUIRE(f.plan("SELECT o.id FROM orders o WHERE o.cust NOT IN (SELECT id FROM customers)", p, state));
    const auto* h = static_cast<const db::hash_join_node*>(find(*p.root, db::node_kind::hash_join));
    REQUIRE(h);
    CHECK(h->type == db::join_type::anti);
    CHECK(h->null_aware);
}

namespace
{

// The programs of a plan's projection: a folded one is a single constant step.
const db::project_node* projection(const db::plan& p)
{
    return static_cast<const db::project_node*>(find(*p.root, db::node_kind::project));
}

}   // namespace

TEST_CASE("constant expressions are folded into one constant; volatile, time and failing ones are not")
{
    fixture f;
    db::plan p;
    std::string state;
    REQUIRE(f.plan("SELECT abs(-5) * 2 + length('abc'), upper('x') || lower('Y'), 1 + NULL::int FROM tiny", p, state));
    const db::project_node* pr = projection(p);
    REQUIRE(pr);
    REQUIRE(pr->exprs.size() == 3);
    for (const db::program& x : pr->exprs)
    {
        CHECK(x.code.size() == 1);
        CHECK(x.code[0].op == db::opcode::constant);
    }
    CHECK(pr->exprs[0].constants[0].first.i32 == 13);
    CHECK(pr->exprs[2].constants[0].second);   // NULL
    // A key's bound folded too: the scan opens at one constant.
    db::plan k;
    REQUIRE(f.plan("SELECT v FROM big_a WHERE id = 2 * 3 + 1", k, state));
    const auto* s = static_cast<const db::scan_node*>(find(*k.root, db::node_kind::scan));
    REQUIRE(s);
    REQUIRE(s->range.lower);
    REQUIRE(s->range.lower->columns.size() == 1);
    CHECK(s->range.lower->columns[0].code.size() == 1);
    // What reads the clock, the session, the row or a random number stays to run.
    db::plan r;
    REQUIRE(f.plan("SELECT random() * 2, now() + interval '1 day', '2024-01-01'::date + 1, id + 1 FROM tiny", r, state));
    const db::project_node* rp = projection(r);
    REQUIRE(rp);
    REQUIRE(rp->exprs.size() == 4);
    CHECK(rp->exprs[0].code.size() > 1);
    CHECK(rp->exprs[1].code.size() > 1);
    // A date literal is a constant already and date + integer immutable: folded, as Postgres folds it.
    CHECK(rp->exprs[2].code.size() == 1);
    CHECK(rp->exprs[3].code.size() > 1);
    // What fails over constants alone fails while planned, as eval_const_expressions makes it fail, rows or none.
    db::plan z;
    CHECK(!f.plan("SELECT 1 / 0 FROM tiny", z, state));
    CHECK(state == "22012");
}
