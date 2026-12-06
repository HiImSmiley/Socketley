// runtime/sql/db_bind and db_plan: statements bound against a catalog and planned -- the access path each WHERE
// gives, the join method, where predicates go around outer joins, sublinks as subplans with their arguments, the
// changes with their defaults, keys and rechecks -- read off the plan's nodes and its EXPLAIN text.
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

TEST_CASE("a primary key's equality reads one row by the key, the rest of WHERE filters it")
{
    fixture f;
    db::plan p;
    std::string state;
    REQUIRE(f.plan("SELECT c FROM sbtest WHERE id = $1 AND pad <> 'x'", p, state, {db::types::int4}));
    const auto* s = static_cast<const db::scan_node*>(find(*p.root, db::node_kind::scan));
    REQUIRE(s);
    REQUIRE(s->range.lower);
    REQUIRE(s->range.upper);
    CHECK(s->range.lower->columns.size() == 1);
    CHECK(s->range.lower->inclusive);
    CHECK(s->filter);
    CHECK(s->rows == doctest::Approx(1));
    CHECK(p.names == std::vector<std::string>{"c"});
    CHECK(p.tag == "SELECT");
    const std::string text = db::explain(p, true, false);
    CHECK(text.rfind("Index Scan using sbtest_pkey on sbtest  (cost=", 0) == 0);
    CHECK(has(text, "Index Cond: (id = $1)"));
    CHECK(has(text, "Filter: (pad <> 'x'::text)"));
}

TEST_CASE("a range of the key is the scan's bounds, ORDER BY the key needs no sort, DESC reads it backward")
{
    fixture f;
    const std::string between = f.explain("SELECT c FROM sbtest WHERE id BETWEEN 10 AND 20 ORDER BY c");
    CHECK(has(between, "Sort"));
    CHECK(has(between, "Index Scan using sbtest_pkey"));
    db::plan p;
    std::string state;
    REQUIRE(f.plan("SELECT id FROM sbtest WHERE id >= 10 AND id < 20", p, state));
    const auto* s = static_cast<const db::scan_node*>(find(*p.root, db::node_kind::scan));
    REQUIRE(s);
    REQUIRE(s->range.lower);
    REQUIRE(s->range.upper);
    CHECK(s->range.lower->inclusive);
    CHECK_FALSE(s->range.upper->inclusive);
    CHECK_FALSE(s->filter);

    const std::string asc = f.explain("SELECT id, c FROM sbtest ORDER BY id LIMIT 10");
    CHECK_FALSE(has(asc, "Sort"));
    CHECK(has(asc, "Limit"));
    const std::string desc = f.explain("SELECT id, c FROM sbtest ORDER BY id DESC LIMIT 10");
    CHECK_FALSE(has(desc, "Sort"));
    CHECK(has(desc, "Seq Scan Backward on sbtest"));
    const std::string other = f.explain("SELECT id, c FROM sbtest ORDER BY c LIMIT 10");
    CHECK(has(other, "Sort Key: c"));
}

TEST_CASE("a secondary index serves its equality; a range on a column that may be NULL is still tested")
{
    fixture f;
    const std::string k = f.explain("SELECT c FROM sbtest WHERE k = 7");
    CHECK(has(k, "Index Scan using k_idx on sbtest"));
    db::plan p;
    std::string state;
    REQUIRE(f.plan("SELECT id FROM orders WHERE cust > 5", p, state));
    const auto* s = static_cast<const db::index_scan_node*>(find(*p.root, db::node_kind::index_scan));
    REQUIRE(s);
    REQUIRE(s->range.lower);
    CHECK_FALSE(s->range.upper);
    // cust may be NULL, which sorts after every value: the bound alone would let those rows through.
    CHECK(s->filter);
    CHECK(s->index_columns.size() == 2);
}

TEST_CASE("a read of only the columns an index entry holds reads the entry alone; a filter's rows are its share")
{
    fixture f;
    db::plan p;
    std::string state;
    REQUIRE(f.plan("SELECT id, cust FROM orders WHERE cust = 5", p, state));
    const auto* s = static_cast<const db::index_scan_node*>(find(*p.root, db::node_kind::index_scan));
    REQUIRE(s);
    CHECK(s->index_only);
    CHECK(s->columns == std::vector<uint16_t>{1, 0, db::absent_column});
    // The entry holds the primary key too, which a Postgres index does not: EXPLAIN names it as Postgres would.
    CHECK_FALSE(s->key_only);
    CHECK(has(db::explain(p, false, false), "Index Scan using orders_cust on orders"));
    db::plan c;
    REQUIRE(f.plan("SELECT cust FROM orders WHERE cust > 5", c, state));
    const auto* k = static_cast<const db::index_scan_node*>(find(*c.root, db::node_kind::index_scan));
    REQUIRE(k);
    CHECK(k->key_only);
    CHECK(has(db::explain(c, false, false), "Index Only Scan using orders_cust on orders"));
    db::plan q;
    REQUIRE(f.plan("SELECT total FROM orders WHERE cust = 5", q, state));
    const auto* t = static_cast<const db::index_scan_node*>(find(*q.root, db::node_kind::index_scan));
    REQUIRE(t);
    CHECK_FALSE(t->index_only);
    CHECK(has(db::explain(q, false, false), "Index Scan using orders_cust on orders"));
    // An equality filters to Postgres' 0.005 of the rows without figures, a range to a third, not a flat half.
    db::plan e, r;
    REQUIRE(f.plan("SELECT * FROM customers WHERE name = 'x'", e, state));
    REQUIRE(f.plan("SELECT * FROM customers WHERE name > 'x'", r, state));
    CHECK(find(*e.root, db::node_kind::scan)->rows == doctest::Approx(50000 * 0.005));
    CHECK(find(*r.root, db::node_kind::scan)->rows == doctest::Approx(50000.0 / 3));
}

TEST_CASE("a join on the inner side's key reads it per outer row; two large sides are hashed")
{
    fixture f;
    db::plan p;
    std::string state;
    REQUIRE(f.plan("SELECT o.total, c.name FROM orders o JOIN customers c ON o.cust = c.id WHERE o.id = $1", p, state,
                   {db::types::int8}));
    const db::node* nl = find(*p.root, db::node_kind::nested_loop);
    REQUIRE(nl);
    REQUIRE(nl->children.size() == 2);
    const auto* inner = static_cast<const db::scan_node*>(nl->children[1].get());
    REQUIRE(inner->kind == db::node_kind::scan);
    REQUIRE(inner->range.lower);
    // The key comes from the outer row: its program reads `outer`.
    REQUIRE(inner->range.lower->columns.size() == 1);
    CHECK(inner->range.lower->columns[0].code[0].op == db::opcode::outer);
    CHECK(static_cast<const db::nested_loop_node*>(nl)->on == std::nullopt);

    const std::string big = f.explain("SELECT a.v, b.v FROM big_a a JOIN big_b b ON a.v = b.v");
    CHECK(has(big, "Hash Join"));
    CHECK(has(big, "Hash Cond: (a.v = b.v)"));
}

TEST_CASE("WHERE on a left join's nullable side stays above the join; its ON goes into that side")
{
    fixture f;
    db::plan p;
    std::string state;
    REQUIRE(f.plan("SELECT c.id FROM customers c LEFT JOIN orders o ON o.cust = c.id AND o.total > 10 "
                   "WHERE o.id IS NULL",
                   p, state));
    const db::node* j = find(*p.root, db::node_kind::nested_loop);
    if (!j)
        j = find(*p.root, db::node_kind::hash_join);
    REQUIRE(j);
    // The IS NULL is a filter above the join, never inside the orders side.
    const db::node* filter = find(*p.root, db::node_kind::filter);
    REQUIRE(filter);
    const bool above = find(*filter, db::node_kind::nested_loop) == j || find(*filter, db::node_kind::hash_join) == j;
    CHECK(above);
    const std::string text = db::explain(p, false, false);
    MESSAGE(text);
    CHECK(has(text, "Filter: (o.id IS NULL)"));
    // Tested inside the orders side it would drop every order before the join could make the NULL row.
    CHECK(text.find("IS NULL") == text.rfind("IS NULL"));
    CHECK(has(text, "Left Join"));
    CHECK(has(text, "(o.total > 10)"));
}

TEST_CASE("GROUP BY is a hash aggregate, HAVING filters above it, DISTINCT groups the output")
{
    fixture f;
    const std::string g = f.explain("SELECT k, count(*) FROM sbtest GROUP BY k HAVING count(*) > 1");
    CHECK(has(g, "HashAggregate"));
    CHECK(has(g, "Filter: (count(*) > 1)"));
    const std::string a = f.explain("SELECT sum(total) FROM orders");
    CHECK(has(a, "Aggregate"));
    const std::string d = f.explain("SELECT DISTINCT k FROM sbtest");
    CHECK(has(d, "HashAggregate"));
    // DISTINCT ON keeps the first row of each run of a sort by its keys, as Postgres' Unique over Sort.
    const std::string on = f.explain("SELECT DISTINCT ON (k) k, c FROM sbtest ORDER BY k, c DESC");
    CHECK(has(on, "Unique"));
    CHECK(has(on, "Sort"));
    CHECK(on.find("Unique") < on.find("Sort"));
    db::plan p;
    std::string state;
    CHECK_FALSE(f.plan("SELECT DISTINCT ON (k) k, c FROM sbtest ORDER BY c", p, state));
    CHECK(state == "42P10");
}

TEST_CASE("a correlated EXISTS is a subplan handed the outer column, which keys its scan")
{
    fixture f;
    db::plan p;
    std::string state;
    REQUIRE(f.plan("SELECT id FROM customers c WHERE EXISTS (SELECT 1 FROM orders o WHERE o.cust = c.id)", p, state));
    REQUIRE(p.subplans.size() == 1);
    const db::node* filter = find(*p.root, db::node_kind::filter);
    REQUIRE(filter);
    const auto& code = static_cast<const db::filter_node*>(filter)->predicate.code;
    const auto call = std::find_if(code.begin(), code.end(),
                                   [](const db::instruction& i) { return i.op == db::opcode::subplan_exists; });
    REQUIRE(call != code.end());
    CHECK(call->args.size() == 1);
    const auto* s = static_cast<const db::index_scan_node*>(find(*p.subplans[0], db::node_kind::index_scan));
    REQUIRE(s);
    REQUIRE(s->range.lower);
    CHECK(s->range.lower->columns[0].code[0].op == db::opcode::outer);
}

TEST_CASE("INSERT fills DEFAULT and the columns not given from the column's default, and carries the check")
{
    fixture f;
    db::plan p;
    std::string state;
    REQUIRE(f.plan("INSERT INTO dflt (id, n) VALUES (1, DEFAULT), (2, 5) RETURNING n", p, state));
    REQUIRE(p.root->kind == db::node_kind::insert);
    const auto& m = static_cast<const db::modify_node&>(*p.root);
    CHECK(m.columns == std::vector<uint16_t>{0, 1});
    REQUIRE(m.defaults.size() == 2);
    CHECK(m.defaults[1]);
    CHECK(m.table.checks.size() == 1);
    CHECK(m.table.key == std::vector<uint16_t>{0});
    CHECK(m.returning.size() == 1);
    CHECK(p.tag == "INSERT");
    const auto* v = static_cast<const db::values_node*>(find(*p.root, db::node_kind::values));
    REQUIRE(v);
    REQUIRE(v->rows.size() == 2);
    // The DEFAULT became the constant 42.
    const db::program& d = v->rows[0][1];
    REQUIRE(d.code.size() == 1);
    CHECK(d.code[0].op == db::opcode::constant);
    CHECK(d.constants.size() == 1);
    CHECK_FALSE(d.constants[0].second);
}

TEST_CASE("UPDATE and DELETE find the rows by WHERE and change them by their key; without one by the row id")
{
    fixture f;
    db::plan p;
    std::string state;
    REQUIRE(f.plan("UPDATE sbtest SET k = k + 1 WHERE id = $1", p, state, {db::types::int4}));
    REQUIRE(p.root->kind == db::node_kind::update);
    const auto& u = static_cast<const db::modify_node&>(*p.root);
    CHECK(u.key_from == std::vector<uint16_t>{0});
    CHECK(u.row_from == std::vector<uint16_t>{0, 1, 2, 3});
    REQUIRE(u.set.size() == 1);
    CHECK(u.set[0].first == 1);
    CHECK(u.recheck);
    CHECK(u.table.indexes.size() == 1);
    CHECK(p.tag == "UPDATE");

    db::plan d;
    REQUIRE(f.plan("DELETE FROM notes WHERE n = 3", d, state));
    REQUIRE(d.root->kind == db::node_kind::delete_);
    const auto& m = static_cast<const db::modify_node&>(*d.root);
    const auto* s = static_cast<const db::scan_node*>(find(*d.root, db::node_kind::scan));
    REQUIRE(s);
    REQUIRE(s->columns.size() == 3);
    CHECK(s->columns[2] == db::hidden_row_id);
    CHECK(m.key_from == std::vector<uint16_t>{2});
}

TEST_CASE("a window function sorts by its window's order first")
{
    fixture f;
    const std::string w = f.explain("SELECT id, row_number() OVER (ORDER BY c) FROM sbtest");
    CHECK(has(w, "WindowAgg"));
    CHECK(has(w, "Sort"));
}

TEST_CASE("set operations, CTEs used twice, and LIMIT over a UNION")
{
    fixture f;
    const std::string u = f.explain("SELECT id FROM sbtest UNION ALL SELECT id FROM sbtest LIMIT 3");
    CHECK(has(u, "Append"));
    CHECK(has(u, "Limit"));
    const std::string e = f.explain("SELECT id FROM sbtest EXCEPT SELECT id FROM sbtest");
    CHECK(has(e, "HashSetOp"));
    db::plan p;
    std::string state;
    REQUIRE(f.plan("WITH t AS (SELECT id FROM sbtest WHERE k = 1) SELECT * FROM t a JOIN t b ON a.id = b.id", p, state));
    REQUIRE(p.subplans.size() == 1);
    CHECK(p.subplans[0]->kind == db::node_kind::materialize);
    CHECK(find(*p.root, db::node_kind::cte_scan));
}

TEST_CASE("a view is its query; conditions on it and on a subquery go inside unless a LIMIT is in the way")
{
    fixture f;
    const std::string v = f.explain("SELECT id FROM big_view WHERE id = 3");
    CHECK(has(v, "Index Scan using big_a_pkey on big_a"));
    CHECK(has(v, "Index Cond: (id = 3)"));
    CHECK(has(v, "Filter: (v > 5)"));
    const std::string s = f.explain("SELECT * FROM (SELECT id, v + 1 AS w FROM big_a) s WHERE w = 10");
    CHECK(has(s, "Filter: ((v + 1) = 10)"));
    const std::string l = f.explain("SELECT * FROM (SELECT id FROM big_a LIMIT 5) s WHERE id = 3");
    CHECK(has(l, "Filter: (id = 3)"));
    CHECK(l.find("Filter") < l.find("Limit"));
    db::plan p;
    std::string state;
    // A view of one table is changed through, as Postgres' automatically updatable views are.
    CHECK(f.plan("DELETE FROM big_view", p, state));
}

TEST_CASE("WITH RECURSIVE is a recursive union over its worktable; a function's alias names its column; CAST cuts")
{
    fixture f;
    db::plan p;
    std::string state;
    REQUIRE(f.plan("WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 10) SELECT n FROM r", p,
                   state));
    REQUIRE(p.subplans.size() == 1);
    const auto* ru = static_cast<const db::recursive_union_node*>(find(*p.subplans[0], db::node_kind::recursive_union));
    REQUIRE(ru);
    CHECK(ru->all);
    REQUIRE(ru->children.size() == 2);
    const auto* w = static_cast<const db::worktable_scan_node*>(find(*ru->children[1], db::node_kind::worktable_scan));
    REQUIRE(w);
    CHECK(w->id == ru->id);
    CHECK_FALSE(find(*ru->children[0], db::node_kind::worktable_scan));
    CHECK(p.names == std::vector<std::string>{"n"});
    CHECK_FALSE(f.plan("WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1.5 FROM r) SELECT n FROM r", p, state));
    CHECK(state == "42804");

    REQUIRE(f.plan("SELECT g FROM generate_series(1, 3) g", p, state));
    CHECK(p.names == std::vector<std::string>{"g"});

    REQUIRE(f.plan("SELECT CAST(c AS varchar(3)), c::varchar(2) FROM sbtest", p, state));
    const auto* pr = static_cast<const db::project_node*>(find(*p.root, db::node_kind::project));
    REQUIRE(pr);
    for (const db::program& e : pr->exprs)
    {
        const auto it = std::find_if(e.code.begin(), e.code.end(),
                                     [](const db::instruction& i) { return i.op == db::opcode::cast; });
        REQUIRE(it != e.code.end());
        CHECK(it->d == 1);
    }
}

TEST_CASE("two scans in the order of their join key are merged; three or more relations are ordered by their costs")
{
    fixture f;
    const std::string m = f.explain("SELECT a.v, b.v FROM big_a a JOIN big_b b ON a.id = b.id");
    CHECK(has(m, "Merge Join"));
    CHECK(has(m, "Merge Cond: (a.id = b.id)"));
    CHECK_FALSE(has(m, "Hash"));
    // tiny joins big_a by a column of a hundred thousand values: about a hundred rows, each finding its big_b row
    // by the key, where the order of the sizes alone would hash a million rows of big_b.
    db::plan p;
    std::string state;
    REQUIRE(f.plan("SELECT t.id, a.id, b.v FROM big_b b, big_a a, tiny t WHERE a.id = b.id AND t.v = a.v", p, state));
    MESSAGE(db::explain(p, false, false));
    const db::node* top = p.root.get();
    while (top && top->kind != db::node_kind::nested_loop && top->kind != db::node_kind::hash_join &&
           top->kind != db::node_kind::merge_join && !top->children.empty())
        top = top->children[0].get();
    REQUIRE(top);
    CHECK(top->kind == db::node_kind::nested_loop);
    REQUIRE(top->children.size() == 2);
    const auto* inner = static_cast<const db::scan_node*>(top->children[1].get());
    REQUIRE(inner->kind == db::node_kind::scan);
    CHECK(inner->range.lower);
    CHECK(inner->label.find("big_b") != std::string::npos);
}

TEST_CASE("EXISTS and IN over a plain subquery become semi joins, NOT EXISTS and NOT IN anti joins; a probe per row stays")
{
    fixture f;
    const std::string ex = f.explain("SELECT o.id FROM orders o WHERE EXISTS (SELECT 1 FROM customers c WHERE c.id = o.cust "
                                     "AND c.name = 'x')");
    CHECK(has(ex, "Hash Semi Join"));
    CHECK(has(f.explain("SELECT o.id FROM orders o WHERE o.cust IN (SELECT id FROM customers WHERE name = 'x')"),
              "Hash Semi Join"));
    CHECK(has(f.explain("SELECT o.id FROM orders o WHERE NOT EXISTS (SELECT 1 FROM customers c WHERE c.id = o.cust)"),
              "Hash Anti Join"));
    db::plan p;
    std::string state;
    REQUIRE(f.plan("SELECT o.id FROM orders o WHERE o.cust NOT IN (SELECT id FROM customers)", p, state));
    const auto* h = static_cast<const db::hash_join_node*>(find(*p.root, db::node_kind::hash_join));
    REQUIRE(h);
    CHECK(h->type == db::join_type::anti);
    CHECK(h->null_aware);
    // One outer row: the subquery is probed by its key once rather than hashed whole.
    CHECK_FALSE(has(f.explain("SELECT o.id FROM orders o WHERE o.id = 5 AND EXISTS (SELECT 1 FROM customers c "
                              "WHERE c.id = o.cust)"),
                    "Semi Join"));
    // A subquery that reads this level other than by an equality of its column stays a subplan.
    CHECK_FALSE(has(f.explain("SELECT o.id FROM orders o WHERE EXISTS (SELECT 1 FROM customers c WHERE c.id > o.cust)"),
                    "Semi Join"));
}
