// runtime/sql/db_stats: the distinct counter, ANALYZE's figures of a skewed table (NULL share, common values,
// histogram, distinct share), the run through the store, the figures through the catalog and back, the shares the
// planner reads from them, and a plan that changes with them.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <filesystem>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include "runtime/sql/db_plan.h"
#include "runtime/sql/db_stats.h"
#include "runtime/sql/db_storage.h"

namespace db = socketley::sql::db;
namespace ast = socketley::sql::ast;
namespace fs = std::filesystem;

namespace
{

// t(id int4 primary key, k int4 not null with half its rows 7, c text with a fifth NULL) and an index on k.
std::shared_ptr<db::relation_desc> table()
{
    auto r = std::make_shared<db::relation_desc>();
    r->id = db::first_user_oid + 1;
    r->tree = db::catalog::tree_of(r->id);
    r->name = "t";
    r->owner = "app";
    const auto col = [](const char* n, int16_t at, db::type_oid t, bool nn) {
        db::column_desc c;
        c.name = n;
        c.attnum = at;
        c.type = {t, -1};
        c.not_null = nn;
        return c;
    };
    r->columns = {col("id", 1, db::types::int4, true), col("k", 2, db::types::int4, true),
                  col("c", 3, db::types::text, false)};
    db::index_desc pk;
    pk.id = db::first_user_oid + 2;
    pk.name = "t_pkey";
    pk.tree = db::catalog::tree_of(pk.id);
    pk.columns = {1};
    pk.desc = {false};
    pk.primary = pk.unique = true;
    db::index_desc k = pk;
    k.id = db::first_user_oid + 3;
    k.name = "t_k";
    k.tree = db::catalog::tree_of(k.id);
    k.columns = {2};
    k.primary = k.unique = false;
    r->indexes = {pk, k};
    return r;
}

// Row `i`: its stored bytes and its key.
void row(int32_t i, std::mt19937& rng, std::string& bytes, std::string& key)
{
    const std::vector<db::type_ref> types{{db::types::int4, -1}, {db::types::int4, -1}, {db::types::text, -1}};
    db::arena a;
    db::datum v[3]{};
    bool nulls[3]{false, false, false};
    v[0].i32 = i;
    v[1].i32 = rng() % 2 ? 7 : static_cast<int32_t>(rng() % 10000);
    nulls[2] = rng() % 5 == 0;
    v[2].s = a.copy("text " + std::to_string(i % 977));
    bytes.clear();
    db::encode_row(types, v, nulls, bytes);
    key.clear();
    const std::vector<db::type_ref> kt{types[0]};
    const bool kn[1]{false}, kd[1]{false};
    db::encode_key(kt, std::span<const db::datum>(v, 1), kn, kd, key);
}

db::table_stats analyzed(uint32_t rows)
{
    db::analyzer an(table());
    std::mt19937 rng(61);
    std::string bytes, key;
    for (uint32_t i = 0; i < rows; ++i)
    {
        row(static_cast<int32_t>(i), rng, bytes, key);
        REQUIRE(an.add(bytes));
    }
    return an.finish(100);
}

}   // namespace

TEST_CASE("the distinct counter is near for many values and exact for few")
{
    db::distinct_counter many, few;
    for (uint64_t i = 0; i < 200000; ++i)
        many.add(i * 0x9e3779b97f4a7c15ull);
    for (uint64_t i = 0; i < 100000; ++i)
        few.add(i % 10);
    CHECK(many.estimate() == doctest::Approx(200000).epsilon(0.03));
    CHECK(few.estimate() == doctest::Approx(10).epsilon(0.01));
}

TEST_CASE("ANALYZE finds the NULL share, the common value, the histogram and the distinct share")
{
    const db::table_stats s = analyzed(100000);
    CHECK(s.rows == 100000);
    REQUIRE(s.columns.size() == 3);
    // id: unique, a share of the rows; its histogram spans them.
    CHECK(s.columns[0].distinct == doctest::Approx(-1).epsilon(0.03));
    CHECK(s.columns[0].common.empty());
    CHECK(s.columns[0].bounds.size() == 101);
    CHECK(s.columns[0].null_frac == 0);
    // k: half of it 7.
    REQUIRE_FALSE(s.columns[1].common.empty());
    CHECK(s.columns[1].common[0] == "7");
    CHECK(s.columns[1].common_freq[0] == doctest::Approx(0.5).epsilon(0.03));
    // c: a fifth NULL, 977 values, all seen.
    CHECK(s.columns[2].null_frac == doctest::Approx(0.2).epsilon(0.05));
    CHECK(s.columns[2].distinct == doctest::Approx(977).epsilon(0.03));

    CHECK(db::eq_share(s, 1, {db::types::int4, -1}, std::string("7")) == doctest::Approx(0.5).epsilon(0.03));
    CHECK(db::eq_share(s, 1, {db::types::int4, -1}, std::string("123")) < 0.001);
    CHECK(db::eq_share(s, 0, {db::types::int4, -1}, std::nullopt) == doctest::Approx(1e-5).epsilon(0.05));
    CHECK(db::range_share(s, 0, {db::types::int4, -1}, std::string("0"), true, std::string("50000"), false) ==
          doctest::Approx(0.5).epsilon(0.03));
    CHECK(db::range_share(s, 0, {db::types::int4, -1}, std::string("90000"), true, std::nullopt, false) ==
          doctest::Approx(0.1).epsilon(0.1));
}

TEST_CASE("ANALYZE reads the table through the store, and its figures go through the catalog and back")
{
    char t[] = "/tmp/sqldb-stats-XXXXXX";
    const std::string dir = ::mkdtemp(t);
    {
        db::disk_store st;
        db::disk_store::options o;
        o.dir = dir + "/db";
        std::string why;
        REQUIRE_MESSAGE(st.open(o, nullptr, why), why);
        auto r = table();
        r->tree = st.new_tree();
        db::commit c;
        c.created = {r->tree};
        std::mt19937 rng(7);
        std::string bytes, key;
        for (int32_t i = 0; i < 5000; ++i)
        {
            row(i, rng, bytes, key);
            c.changes.push_back({r->tree, key, bytes});
        }
        std::vector<db::commit> v{std::move(c)};
        bool ok = false;
        st.commit(std::move(v), [&](bool x, std::vector<uint64_t>) { ok = x; });
        REQUIRE(ok);
        // 5000 rows: the run goes on at a newer snapshot after 4096, the row it read last not counted twice.
        db::analyze_run run(st, r);
        db::step s = db::step::wait;
        for (int i = 0; i < 10000 && s == db::step::wait; ++i)
            s = run.run([] {});
        REQUIRE(s == db::step::row);
        CHECK(run.result().rows == 5000);
        CHECK(st.snapshot_pins() == 0);
        CHECK(run.result().pages >= 1);

        std::vector<db::catalog_change> ch;
        db::catalog::initial(ch);
        db::catalog::put_relation(*r, ch);
        db::catalog::put_statistics(r->id, run.result(), ch);
        db::catalog_view empty;
        const auto view = db::catalog::with(empty, ch);
        const db::table_stats* back = view->statistics(r->id);
        REQUIRE(back);
        CHECK(back->rows == 5000);
        CHECK(back->columns[1].common == run.result().columns[1].common);
        CHECK(back->columns[0].bounds == run.result().columns[0].bounds);
        // DROP TABLE takes them along.
        std::vector<db::catalog_change> drop;
        db::catalog::drop_relation(*r, drop);
        CHECK_FALSE(db::catalog::with(*view, drop)->statistics(r->id));
    }
    fs::remove_all(dir);
}

TEST_CASE("with the figures, a common value is read by a scan and a rare one by the index")
{
    auto r = table();
    r->rows = 100000;
    std::vector<db::catalog_change> ch;
    db::catalog::initial(ch);
    db::catalog::put_relation(*r, ch);
    db::catalog::put_statistics(r->id, analyzed(100000), ch);
    db::catalog_view empty;
    const auto view = db::catalog::with(empty, ch);
    db::bind_context cx;
    cx.catalog = view.get();
    cx.user = "app";
    cx.superuser = true;
    const auto plan = [&](const std::string& sql) {
        std::vector<ast::statement_ptr> stmts;
        ast::parse_error pe;
        REQUIRE(ast::parse(sql, stmts, pe));
        std::unique_ptr<db::query> q;
        db::bind_error be;
        REQUIRE_MESSAGE(db::bind(*stmts[0], cx, q, be), be.message);
        db::plan_options o;
        o.bind = &cx;
        db::plan p;
        db::plan_error err;
        REQUIRE_MESSAGE(db::make_plan(*q, o, p, err), err.message);
        const std::string text = db::explain(p, true, false);
        MESSAGE(sql << "\n" << text);
        return text;
    };
    const std::string common = plan("SELECT c FROM t WHERE k = 7");
    CHECK(common.find("Seq Scan on t") != std::string::npos);
    CHECK(common.find("rows=") != std::string::npos);
    const std::string rare = plan("SELECT c FROM t WHERE k = 123");
    CHECK(rare.find("Index Scan using t_k on t") != std::string::npos);
}
