// runtime/sql/db_exec: statements parsed, bound, planned and run over the in-memory store, each answer compared with
// Postgres 18.7's on the same schema (sqldb_exec_cases.inc), once as the store answers at once and once with reads
// that wait for their page.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include "runtime/sql/db_datetime.h"
#include "runtime/sql/db_exec.h"
#include "runtime/sql/db_plan.h"
#include "shared/sql/sql_parse.h"
#include "sqldb_mem_store.h"

namespace db = socketley::sql::db;
namespace ast = socketley::sql::ast;

#include "sqldb_exec_cases.inc"

namespace
{

db::column_desc col(const char* name, int16_t attnum, db::type_ref t, bool not_null = false)
{
    db::column_desc c;
    c.name = name;
    c.attnum = attnum;
    c.type = t;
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

class collect final : public db::sink
{
public:
    explicit collect(const db::zone* tz) : m_tz(tz) {}
    std::vector<std::string> lines;
    void columns(const std::vector<std::string>&, const std::vector<db::type_ref>&) override {}
    bool rows(const db::batch& b) override
    {
        for (uint16_t r = 0; r < b.rows; ++r)
        {
            std::string line;
            for (size_t c = 0; c < b.cols.size(); ++c)
            {
                if (c)
                    line += '|';
                if (b.cols[c].null(r))
                    line += "NULL";
                else
                    db::to_text(db::type_ref{b.cols[c].type.oid, -1}, b.cols[c].values[r], line, m_tz);
            }
            lines.push_back(std::move(line));
        }
        return true;
    }
    void when_writable(std::function<void()> resume) override { resume(); }

private:
    const db::zone* m_tz;
};

// The schema of exec_oracle.py, as the catalog keeps it.
struct fixture
{
    db::test::mem_store store;
    db::lock_manager locks;
    db::txn_manager mgr{store, locks, {}};
    std::shared_ptr<const db::catalog_view> view;
    db::bind_context bcx;
    db::zone utc;

    explicit fixture(double wait_chance)
    {
        store.wait_chance = wait_chance;
        db::dt::load_zone("UTC", utc);
        std::vector<db::catalog_change> ch;
        db::catalog::initial(ch);
        db::oid next = db::first_user_oid + 1;
        const auto table = [&](const char* name, std::vector<db::column_desc> cols) {
            db::relation_desc r;
            r.id = next++;
            r.tree = db::catalog::tree_of(r.id);
            r.name = name;
            r.owner = "app";
            r.columns = std::move(cols);
            r.rows = 100;
            return r;
        };
        const db::type_ref i4{db::types::int4, -1}, i8{db::types::int8, -1}, txt{db::types::text, -1};
        const db::type_ref num{db::types::numeric, ((10 << 16) | 2) + 4};
        const auto fk = [&](const char* name, int16_t c, db::oid ref, db::fk_action on_delete) {
            db::constraint_desc k;
            k.id = next++;
            k.name = name;
            k.k = db::constraint_desc::kind::foreign;
            k.columns = {c};
            k.ref_relation = ref;
            k.ref_columns = {1};
            k.on_delete = on_delete;
            return k;
        };
        auto t = table("t", {col("id", 1, i4, true), col("k", 2, i4, true), col("v", 3, txt), col("n", 4, num)});
        t.indexes.push_back(index("t_pkey", next++, {1}, true, true));
        t.indexes.push_back(index("t_k", next++, {2}, false, false));
        db::catalog::put_relation(t, ch);
        auto p = table("p", {col("id", 1, i8, true), col("name", 2, txt)});
        p.indexes.push_back(index("p_pkey", next++, {1}, true, true));
        p.indexes.push_back(index("p_name_key", next++, {2}, false, true));
        db::catalog::put_relation(p, ch);
        auto c = table("c", {col("id", 1, i4, true), col("p_id", 2, i8), col("note", 3, txt)});
        c.indexes.push_back(index("c_pkey", next++, {1}, true, true));
        c.indexes.push_back(index("c_p", next++, {2}, false, false));
        c.constraints.push_back(fk("c_p_id_fkey", 2, p.id, db::fk_action::cascade));
        db::catalog::put_relation(c, ch);
        auto n = col("n", 2, i4);
        n.default_sql = "42";
        auto s = col("s", 3, txt, true);
        s.default_sql = "'x'::text";
        auto d = table("d", {col("id", 1, i4, true), n, s});
        d.indexes.push_back(index("d_pkey", next++, {1}, true, true));
        db::constraint_desc ck;
        ck.id = next++;
        ck.name = "d_n_check";
        ck.k = db::constraint_desc::kind::check;
        ck.columns = {2};
        ck.check_sql = "n > 0";
        d.constraints.push_back(ck);
        db::catalog::put_relation(d, ch);
        auto r = table("r", {col("id", 1, i4, true), col("p_id", 2, i8)});
        r.indexes.push_back(index("r_pkey", next++, {1}, true, true));
        r.constraints.push_back(fk("r_p_id_fkey", 2, p.id, db::fk_action::no_action));
        db::catalog::put_relation(r, ch);
        db::catalog_view empty;
        view = db::catalog::with(empty, ch);
        bcx.catalog = view.get();
        bcx.user = "app";
        bcx.superuser = true;
        bcx.time_zone = &utc;
    }

    void settle()
    {
        while (store.run_pending())
        {
        }
    }

    // A statement run in a transaction of its own; its rows, its tag, or its SQLSTATE.
    std::string run(const std::string& sql)
    {
        std::vector<ast::statement_ptr> stmts;
        ast::parse_error pe;
        if (!ast::parse(sql, stmts, pe))
            return "ERROR " + pe.sqlstate;
        REQUIRE(stmts.size() == 1);
        std::unique_ptr<db::query> q;
        db::bind_error be;
        if (!db::bind(*stmts[0], bcx, q, be))
            return "ERROR " + be.sqlstate + " (bind: " + be.message + ")";
        db::plan_options o;
        o.bind = &bcx;
        o.time_zone = &utc;
        db::plan pl;
        db::plan_error err;
        if (!db::make_plan(*q, o, pl, err))
            return "ERROR " + err.sqlstate + " (plan: " + err.message + ")";
        auto t = mgr.begin(1, {});
        collect out(&utc);
        db::eval_context cx{nullptr, &utc, 1000, 1};
        db::exec_options eo;
        bool done = false;
        db::db_error result;
        uint64_t count = 0;
        {
            db::statement_run sr(pl, *t, {}, cx, eo, out);
            sr.start([&](db::db_error e, uint64_t n) {
                done = true;
                result = std::move(e);
                count = n;
            });
            for (int spins = 0; !done && spins < 100000; ++spins)
                if (!store.run_pending())
                    break;
            REQUIRE_MESSAGE(done, sql);
        }
        if (result)
        {
            t->rollback();
            return "ERROR " + result.sqlstate;
        }
        bool committed = false;
        db::db_error cerr;
        t->commit([&](db::db_error e, uint64_t) {
            committed = true;
            cerr = std::move(e);
        });
        settle();
        REQUIRE(committed);
        if (cerr)
            return "ERROR " + cerr.sqlstate;
        std::string upper = sql;
        std::transform(upper.begin(), upper.end(), upper.begin(), [](unsigned char ch) { return std::toupper(ch); });
        const bool ordered = upper.find(" ORDER BY ") != std::string::npos;
        if (!ordered)
            std::sort(out.lines.begin(), out.lines.end());
        std::string text;
        if (pl.tag == "INSERT" || pl.tag == "UPDATE" || pl.tag == "DELETE")
            text = pl.tag + (pl.tag == "INSERT" ? " 0 " : " ") + std::to_string(count);
        for (const std::string& l : out.lines)
            text += (text.empty() ? "" : "\n") + l;
        return text;
    }
};

void run_all(double wait_chance)
{
    fixture f(wait_chance);
    int wrong = 0;
    for (const exec_case& c : exec_cases)
    {
        if (std::getenv("SQLDB_EXEC_TRACE"))
            std::fprintf(stderr, "> %s\n", c.sql);
        const std::string got = f.run(c.sql);
        if (got == c.want)
            continue;
        ++wrong;
        std::printf("%s\n  want: %s\n  got:  %s\n", c.sql, c.want, got.c_str());
    }
    CHECK(wrong == 0);
}

}   // namespace

TEST_CASE("statements answer as Postgres does") { run_all(0.0); }

TEST_CASE("statements answer as Postgres does while reads wait for their pages") { run_all(0.3); }
