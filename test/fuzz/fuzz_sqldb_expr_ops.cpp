// Fuzz target: the sql database's expressions end to end -- parsed, bound, planned and run by db_exec over a small
// table in the in-memory store, as a client's SELECT runs them.
//
// The input drives a generator of expressions over t(id int4, i int4, n numeric, s text, d date, b bool, j jsonb,
// a int4[], ts timestamptz) of five rows: operators, functions, CASE, casts, sublinks, IN lists, arrays, aggregates
// and window calls, nested to a bounded depth.  An input whose first byte is '!' is the expression's text itself
// (the corpus's seeds).
//
// Properties checked, beyond "did it crash" (the target runs under ASan and UBSan):
//   * a statement refused carries a SQLSTATE and a message, and never XX000 or XX001 (an internal error: the
//     binder, the planner or the executor lost track of something);
//   * the statement ends within its deadline (statement_timeout through exec_options);
//   * running it twice gives the same answer (no state left behind between runs), unless it is volatile.
//
// WHAT THIS TARGET DOES NOT COVER: whether the answers are Postgres' answers; test_sqldb_exec and test_sqldb_funcs
// compare those with a real Postgres.

#include "fuzz_common.h"
#include "runtime/sql/db_datetime.h"
#include "runtime/sql/db_exec.h"
#include "runtime/sql/db_plan.h"
#include "runtime/sql/db_sequence.h"
#include "shared/sql/sql_parse.h"
#include "sqldb_mem_store.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <csignal>
#include <unistd.h>
#include <memory>
#include <string>
#include <vector>

namespace db = socketley::sql::db;
namespace ast = socketley::sql::ast;

namespace
{

class bytes
{
public:
    bytes(const uint8_t* d, size_t n) : m_d(d), m_n(n) {}
    uint8_t next() { return m_at < m_n ? m_d[m_at++] : 0; }
    bool done() const { return m_at >= m_n; }

private:
    const uint8_t* m_d;
    size_t m_n;
    size_t m_at{0};
};

const char* const columns[] = {"id", "i", "n", "s", "d", "b", "j", "a", "ts"};
const char* const binary_ops[] = {"+", "-", "*", "/", "%", "||", "=", "<>", "<", ">=", "AND", "OR", "LIKE", "ILIKE",
                                  "~", "->", "->>", "@>", "^", "IS DISTINCT FROM", "&", "#>", "?", "<<"};
const char* const literals[] = {"0", "1", "-1", "2147483647", "1.5", "'x'", "''", "'a%'", "NULL", "true", "false",
                                "'2024-02-29'::date", "'{1,2,3}'::int4[]", "'{\"k\": [1, {\"z\": null}]}'::jsonb",
                                "interval '1 day'", "'NaN'::numeric", "'infinity'::timestamptz", "9.99e30", "'é'",
                                "ARRAY['a', NULL]", "E'\\\\x00'", "'1 mon'::interval", "now()", "'{}'::int4[]"};
const char* const types[] = {"int4", "int8", "numeric(5,2)", "text", "varchar(2)", "date", "bool", "jsonb", "int4[]",
                             "float8", "interval", "timestamptz", "char(3)", "uuid", "bytea"};
struct fn
{
    const char* name;
    int args;
};
const fn functions[] = {{"abs", 1}, {"length", 1}, {"substr", 2}, {"substr", 3}, {"coalesce", 2}, {"nullif", 2},
                        {"greatest", 3}, {"least", 2}, {"round", 2}, {"upper", 1}, {"lower", 1}, {"jsonb_typeof", 1},
                        {"array_length", 2}, {"date_trunc", 2}, {"to_char", 2}, {"concat", 3}, {"format", 2},
                        {"replace", 3}, {"split_part", 3}, {"jsonb_build_object", 2}, {"to_jsonb", 1},
                        {"array_append", 2}, {"cardinality", 1}, {"md5", 1}, {"trim", 1}, {"sqrt", 1}, {"power", 2},
                        {"mod", 2}, {"regexp_replace", 3}, {"left", 2}, {"lpad", 3}, {"string_to_array", 2},
                        {"array_to_string", 2}, {"extract_day", 1}, {"age", 2}, {"make_interval", 2}, {"jsonb_set", 3}};

std::string expr(bytes& in, int depth)
{
    const uint8_t k = depth >= 5 ? in.next() % 3 : in.next() % 14;
    switch (k)
    {
    case 0: return columns[in.next() % std::size(columns)];
    case 1: return literals[in.next() % std::size(literals)];
    case 2: return std::to_string(static_cast<int8_t>(in.next()));
    case 3:
        return "(" + expr(in, depth + 1) + " " + binary_ops[in.next() % std::size(binary_ops)] + " " + expr(in, depth + 1) + ")";
    case 4:
    {
        const uint8_t u = in.next() % 5;
        const std::string x = expr(in, depth + 1);
        return u == 0 ? "(NOT " + x + ")" : u == 1 ? "(-" + x + ")" : u == 2 ? "(" + x + " IS NULL)"
             : u == 3 ? "(" + x + " IS NOT TRUE)" : "(" + x + " IS NOT DISTINCT FROM " + expr(in, depth + 1) + ")";
    }
    case 5:
    {
        const fn& f = functions[in.next() % std::size(functions)];
        if (std::string_view(f.name) == "extract_day")
            return "extract(day FROM " + expr(in, depth + 1) + ")";
        std::string s = std::string(f.name) + "(";
        for (int a = 0; a < f.args; ++a)
            s += (a ? ", " : "") + expr(in, depth + 1);
        return s + ")";
    }
    case 6:
        return "CASE WHEN " + expr(in, depth + 1) + " THEN " + expr(in, depth + 1) + " ELSE " + expr(in, depth + 1) + " END";
    case 7: return "CAST(" + expr(in, depth + 1) + " AS " + types[in.next() % std::size(types)] + ")";
    case 8:
        return "(SELECT " + std::string(in.next() % 2 ? "max(" : "min(") + expr(in, depth + 1) + ") FROM t t2 WHERE t2.id " +
               (in.next() % 2 ? "<" : "=") + " t.id)";
    case 9: return "(" + expr(in, depth + 1) + " IN (" + expr(in, depth + 1) + ", " + expr(in, depth + 1) + "))";
    case 10: return "ARRAY[" + expr(in, depth + 1) + ", " + expr(in, depth + 1) + "]";
    case 11: return "(" + expr(in, depth + 1) + ")[" + expr(in, depth + 1) + "]";
    case 12: return "EXISTS (SELECT 1 FROM t t3 WHERE t3.i = " + expr(in, depth + 1) + ")";
    default: return expr(in, depth + 1) + "::" + types[in.next() % std::size(types)];
    }
}

db::column_desc col(const char* name, int16_t attnum, db::type_ref t)
{
    db::column_desc c;
    c.name = name;
    c.attnum = attnum;
    c.type = t;
    return c;
}

class sink final : public db::sink
{
public:
    explicit sink(const db::zone* tz) : m_tz(tz) {}
    std::string text;
    void columns(const std::vector<std::string>&, const std::vector<db::type_ref>&) override {}
    bool rows(const db::batch& b) override
    {
        for (uint16_t r = 0; r < b.rows; ++r)
            for (size_t c = 0; c < b.cols.size(); ++c)
            {
                if (b.cols[c].null(r))
                    text += "N";
                else
                    db::to_text(db::type_ref{b.cols[c].type.oid, -1}, b.cols[c].values[r], text, m_tz);
                text += c + 1 < b.cols.size() ? "|" : "\n";
            }
        return true;
    }
    void when_writable(std::function<void()> resume) override { resume(); }

private:
    const db::zone* m_tz;
};

// The database the inputs run against: built once, its table's rows written once.
struct world
{
    db::test::mem_store store;
    db::lock_manager locks;
    db::txn_manager mgr{store, locks, {}};
    std::shared_ptr<const db::catalog_view> view;
    db::bind_context bcx;
    db::zone utc;

    world()
    {
        db::dt::load_zone("UTC", utc);
        std::vector<db::catalog_change> ch;
        db::catalog::initial(ch);
        db::relation_desc r;
        r.id = db::first_user_oid + 1;
        r.tree = db::catalog::tree_of(r.id);
        r.name = "t";
        r.owner = "app";
        r.rows = 5;
        r.columns = {col("id", 1, {db::types::int4, -1}), col("i", 2, {db::types::int4, -1}),
                     col("n", 3, {db::types::numeric, -1}), col("s", 4, {db::types::text, -1}),
                     col("d", 5, {db::types::date, -1}), col("b", 6, {db::types::bool_, -1}),
                     col("j", 7, {db::types::jsonb, -1}), col("a", 8, {db::types::int4_array, -1}),
                     col("ts", 9, {db::types::timestamptz, -1})};
        db::index_desc pk;
        pk.id = db::first_user_oid + 2;
        pk.name = "t_pkey";
        pk.tree = db::catalog::tree_of(pk.id);
        pk.columns = {1};
        pk.desc = {false};
        pk.primary = pk.unique = true;
        r.indexes.push_back(pk);
        db::catalog::put_relation(r, ch);
        db::catalog_view empty;
        view = db::catalog::with(empty, ch);
        bcx.catalog = view.get();
        bcx.user = "app";
        bcx.superuser = true;
        bcx.time_zone = &utc;
        run("INSERT INTO t VALUES (1, 10, 1.5, 'abc', '2024-01-01', true, '{\"a\": 1}', '{1,2}', '2024-01-01 12:00+00'),"
            " (2, NULL, -0.25, '', NULL, false, '[1, \"x\"]', '{}', NULL), (3, -7, NULL, 'Ünï', '1999-12-31', NULL,"
            " 'null', NULL, 'infinity'), (4, 2147483647, 1e20, NULL, '2026-03-29', true, NULL, '{NULL,5}',"
            " '2026-03-29 01:30+00'), (5, 0, 0, 'a%b', '0001-01-01 BC', false, '\"s\"', '{3}', '-infinity')");
    }

    // The statement's answer, or ERROR and its SQLSTATE; a refusal checked as the header says.
    std::string run(const std::string& sql)
    {
        std::vector<ast::statement_ptr> stmts;
        ast::parse_error pe;
        if (!ast::parse(sql, stmts, pe) || stmts.size() != 1)
            return "ERROR parse";
        std::unique_ptr<db::query> q;
        db::bind_error be;
        if (!db::bind(*stmts[0], bcx, q, be))
        {
            FUZZ_CHECK(!be.sqlstate.empty() && be.sqlstate != "XX000", "the binder refused with an internal error");
            return "ERROR " + be.sqlstate;
        }
        db::plan_options o;
        o.bind = &bcx;
        o.time_zone = &utc;
        db::plan pl;
        db::plan_error err;
        if (!db::make_plan(*q, o, pl, err))
        {
            FUZZ_CHECK(!err.sqlstate.empty() && err.sqlstate != "XX000", "the planner refused with an internal error");
            return "ERROR " + err.sqlstate;
        }
        auto t = mgr.begin(1, {});
        sink out(&utc);
        db::eval_context cx{nullptr, &utc, 1000, 1};
        db::exec_options eo;
        const auto clock = [] {
            return static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
        };
        eo.now_us = clock;
        eo.deadline_us = clock() + 2'000'000;
        eo.budget_us = UINT64_MAX;
        bool done = false;
        db::db_error result;
        {
            db::statement_run sr(pl, *t, {}, cx, eo, out);
            sr.start([&](db::db_error e, uint64_t) {
                done = true;
                result = std::move(e);
            });
            while (!done && store.run_pending())
            {
            }
            FUZZ_CHECK(done, "a statement neither ended nor waited on anything");
        }
        if (result)
        {
            FUZZ_CHECK(!result.message.empty() || result.sqlstate == "57014", "an error without a message");
            FUZZ_CHECK(result.sqlstate != "XX000" && result.sqlstate != "XX001", "the executor failed with an internal error");
            t->rollback();
            return "ERROR " + result.sqlstate;
        }
        bool committed = false;
        t->commit([&](db::db_error, uint64_t) { committed = true; });
        while (store.run_pending())
        {
        }
        FUZZ_CHECK(committed, "a commit that never answered");
        return out.text;
    }
};

// A statement that does not end in ten seconds is a finding: its text goes to stderr, then the abort.
std::string g_sql;

void on_alarm(int)
{
    static const char head[] = "\nfuzz_sqldb_expr_ops: a statement hung: ";
    ssize_t w = ::write(2, head, sizeof head - 1);
    w = ::write(2, g_sql.data(), g_sql.size());
    w = ::write(2, "\n", 1);
    (void)w;
    std::abort();
}

world& the_world()
{
    static world* w = new world;
    return *w;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = fuzz::never_null(data);
    world& w = the_world();
    std::string sql;
    if (size > 0 && data[0] == '!')
        sql = "SELECT " + std::string(reinterpret_cast<const char*>(data + 1), size - 1) + " FROM t";
    else
    {
        bytes in(data, size);
        const uint8_t shape = in.next() % 5;
        const std::string e1 = expr(in, 0), e2 = expr(in, 1);
        switch (shape)
        {
        case 0: sql = "SELECT " + e1 + ", " + e2 + " FROM t ORDER BY id"; break;
        case 1: sql = "SELECT id FROM t WHERE " + e1 + " ORDER BY id"; break;
        case 2: sql = "SELECT count(*), max(" + e1 + "), string_agg(CAST(" + e2 + " AS text), ',' ORDER BY id) FROM t"; break;
        case 3: sql = "SELECT " + e1 + ", row_number() OVER (ORDER BY " + e2 + ", id) FROM t ORDER BY id"; break;
        default: sql = "SELECT " + e1 + " FROM t GROUP BY 1 ORDER BY 1"; break;
        }
    }
    g_sql = sql;
    if (std::getenv("FUZZ_SQL_TRACE"))
        std::fprintf(stderr, "> %s\n", sql.c_str());
    std::signal(SIGALRM, on_alarm);
    ::alarm(10);
    const std::string first = w.run(sql);
    // No state is left behind: a second run answers alike (now() is the statement's time, fixed here).
    if (sql.find("random") == std::string::npos && sql.find("clock_timestamp") == std::string::npos &&
        sql.find("gen_random") == std::string::npos && first != "ERROR 57014" &&
        !first.starts_with("ERROR 53"))
    {
        const std::string second = w.run(sql);
        // A cancel or a resource refusal (class 53) depends on the machine's load, not on the statement.
        const bool load = second == "ERROR 57014" || second.starts_with("ERROR 53");
        if (second != first && !load)
        {
            fuzz::dump("first", reinterpret_cast<const uint8_t*>(first.data()), first.size());
            fuzz::dump("second", reinterpret_cast<const uint8_t*>(second.data()), second.size());
        }
        FUZZ_CHECK(second == first || load, "a statement answered differently the second time");
    }
    ::alarm(0);
    return 0;
}
