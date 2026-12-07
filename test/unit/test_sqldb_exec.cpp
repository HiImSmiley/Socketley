// runtime/sql/db_exec: statements parsed, bound, planned and run over the in-memory store, each answer compared with
// Postgres 18.7's on the same schema (sqldb_exec_cases.inc), once as the store answers at once and once with reads
// that wait for their page.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <map>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include "runtime/sql/db_datetime.h"
#include "runtime/sql/db_exec.h"
#include "runtime/sql/db_plan.h"
#include "runtime/sql/db_sequence.h"
#include "shared/sql/sql_parse.h"
#include "sqldb_mem_store.h"

namespace db = socketley::sql::db;
namespace ast = socketley::sql::ast;

#include "sqldb_exec_cases.inc"
#include "sqldb_copy_cases.inc"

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

// The session's side of sequences and row ids, over the store's block allocator.
class test_host final : public db::session_host
{
public:
    explicit test_host(db::store& s) : alloc(s) {}
    db::block_allocator alloc;
    db::session_sequences used;
    struct seq
    {
        db::tree_id state;
        db::sequence_desc d;
        std::string name;
    };
    std::map<uint32_t, seq> seqs;

    answer nextval(uint32_t id, int64_t& out, db::db_error& err, std::function<void()> ready) override
    {
        const auto it = seqs.find(id);
        if (it == seqs.end())
        {
            err = db::db_error{"42P01", "no such sequence"};
            return answer::error;
        }
        const auto a = static_cast<answer>(alloc.next(it->second.state, it->second.d, it->second.name, out, err, std::move(ready)));
        if (a == answer::ok)
            used.used(id, out);
        return a;
    }
    answer setval(uint32_t id, int64_t v, bool is_called, db::db_error& err, std::function<void()> ready) override
    {
        const auto it = seqs.find(id);
        if (it == seqs.end())
        {
            err = db::db_error{"42P01", "no such sequence"};
            return answer::error;
        }
        const auto a = static_cast<answer>(alloc.set(it->second.state, it->second.d, it->second.name, v, is_called, err, std::move(ready)));
        if (a == answer::ok && is_called)
            used.used(id, v);
        return a;
    }
    bool currval(uint32_t id, int64_t& out, db::db_error& err) override
    {
        const auto it = used.last.find(id);
        if (it == used.last.end())
        {
            err = db::db_error{"55000", "currval of sequence is not yet defined in this session"};
            return false;
        }
        out = it->second;
        return true;
    }
    bool lastval(int64_t& out, db::db_error& err) override
    {
        if (!used.last_used)
        {
            err = db::db_error{"55000", "lastval is not yet defined in this session"};
            return false;
        }
        out = used.last[used.last_used];
        return true;
    }
    answer next_row_id(uint32_t state, int64_t& out, db::db_error& err, std::function<void()> ready) override
    {
        return static_cast<answer>(alloc.next_row_id(state, out, err, std::move(ready)));
    }
    bool setting(std::string_view name, std::string& out) override
    {
        if (name != "work_mem")
            return false;
        out = "64MB";
        return true;
    }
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
    test_host host{store};
    db::oid seq_oid{0}, seq2_oid{0};
    db::tree_id seq_tree{0};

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
        // s(id int4 DEFAULT nextval(<s_id_seq>), v text) with a sequence of max 40, and nk(a, b) without a key.
        seq_oid = next++;
        seq_tree = db::catalog::tree_of(seq_oid);
        db::sequence_desc sd;
        sd.max = 40;
        sd.type = i8;
        host.seqs[static_cast<uint32_t>(seq_oid)] = test_host::seq{seq_tree, sd, "s_id_seq"};
        auto sid = col("id", 1, i4, true);
        sid.default_sql = "nextval(" + std::to_string(seq_oid) + ")";
        auto st = table("s", {sid, col("v", 2, txt)});
        st.indexes.push_back(index("s_pkey", next++, {1}, true, true));
        db::catalog::put_relation(st, ch);
        // s2(id DEFAULT nextval(<s2_id_seq>), v), a sequence without a bound near.
        seq2_oid = next++;
        db::sequence_desc sd2;
        sd2.type = i8;
        host.seqs[static_cast<uint32_t>(seq2_oid)] = test_host::seq{db::catalog::tree_of(seq2_oid), sd2, "s2_id_seq"};
        auto s2id = col("id", 1, i4, true);
        s2id.default_sql = "nextval(" + std::to_string(seq2_oid) + ")";
        auto s2 = table("s2", {s2id, col("v", 2, txt)});
        s2.indexes.push_back(index("s2_pkey", next++, {1}, true, true));
        db::catalog::put_relation(s2, ch);
        auto nk = table("nk", {col("a", 1, i4), col("b", 2, txt)});
        nk.hidden_key = true;
        nk.rowid_state = db::catalog::tree_of(next++);
        db::catalog::put_relation(nk, ch);
        auto cp = table("cp", {col("id", 1, i4), col("a", 2, txt), col("b", 3, db::type_ref{db::types::numeric, ((8 << 16) | 2) + 4}),
                               col("c", 4, db::type_ref{db::types::date, -1})});
        cp.hidden_key = true;
        cp.rowid_state = db::catalog::tree_of(next++);
        db::catalog::put_relation(cp, ch);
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
    uint64_t work_mem = 64u << 20;
    uint64_t timeout_us = 0;   // statement_timeout on a real clock, with no budget to park on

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
        cx.host = &host;
        db::exec_options eo;
        eo.work_mem = work_mem;
        eo.temp_dir = "/tmp";
        if (timeout_us)
        {
            eo.now_us = [] {
                return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                                                 std::chrono::steady_clock::now().time_since_epoch())
                                                 .count());
            };
            eo.deadline_us = eo.now_us() + timeout_us;
            eo.budget_us = UINT64_MAX;
        }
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
        // A refusal at binding or planning carries its message after the SQLSTATE, which is all the case names.
        const std::string_view want = c.want;
        if (got == want || (want.starts_with("ERROR ") && got.starts_with(std::string(want) + " (")))
            continue;
        ++wrong;
        std::printf("%s\n  want: %s\n  got:  %s\n", c.sql, c.want, got.c_str());
    }
    CHECK(wrong == 0);
}

}   // namespace

TEST_CASE("statements answer as Postgres does") { run_all(0.0); }

TEST_CASE("an aggregate past work_mem spills its new groups' rows to partitions and aggregates them after")
{
    for (const double w : {0.0, 0.3})
    {
        fixture f(w);
        const std::string q = "SELECT g % 2003, count(*), sum(g), min(g::text), string_agg((g % 7)::text, '' ORDER BY g), "
                              "count(DISTINCT g % 5) FROM generate_series(1, 30000) g GROUP BY 1 ORDER BY 1";
        const std::string in_memory = f.run(q);
        f.work_mem = 32 << 10;
        const uint64_t before = db::spill_bytes_written();
        CHECK(f.run(q) == in_memory);
        CHECK(db::spill_bytes_written() > before);
        CHECK(std::count(in_memory.begin(), in_memory.end(), '\n') == 2002);
    }
}

TEST_CASE("a statement waiting on a row lock ends with 57014 when it is cancelled")
{
    fixture f(0.0);
    REQUIRE(f.run("INSERT INTO t VALUES (100, 1, 'x', 1)") == "INSERT 0 1");
    // Another transaction holds the row; the update waits on its lock until the cancel.
    auto holder = f.mgr.begin(2, {});
    REQUIRE(!holder->statement_begin());
    bool locked = false;
    std::string key;
    const db::type_ref i4{db::types::int4, -1};
    db::datum id{};
    id.i32 = 100;
    const bool no[1] = {false};
    db::encode_key(std::span<const db::type_ref>(&i4, 1), std::span<const db::datum>(&id, 1), no, no, key);
    const db::relation_desc* rel = f.view->relation(db::public_namespace, "t");
    REQUIRE(rel);
    holder->lock_row(rel->tree, key, db::row_mode::update, db::lock_wait::block,
                     [&](db::txn::lock_outcome o) { locked = o.k == db::txn::lock_outcome::kind::ok; });
    f.settle();
    REQUIRE(locked);
    std::vector<ast::statement_ptr> stmts;
    ast::parse_error pe;
    REQUIRE(ast::parse("UPDATE t SET k = 2 WHERE id = 100", stmts, pe));
    std::unique_ptr<db::query> q;
    db::bind_error be;
    REQUIRE(db::bind(*stmts[0], f.bcx, q, be));
    db::plan_options o;
    o.bind = &f.bcx;
    db::plan pl;
    db::plan_error err;
    REQUIRE(db::make_plan(*q, o, pl, err));
    auto t = f.mgr.begin(1, {});
    collect out(&f.utc);
    db::eval_context cx{nullptr, &f.utc, 1000, 1};
    db::statement_run sr(pl, *t, {}, cx, db::exec_options{}, out);
    bool done = false;
    db::db_error result;
    sr.start([&](db::db_error e, uint64_t) {
        done = true;
        result = std::move(e);
    });
    f.settle();
    CHECK_FALSE(done);   // waiting on the row's lock
    sr.cancel();
    f.settle();
    CHECK(done);
    CHECK(result.sqlstate == "57014");
    t->rollback();
    holder->rollback();
}

// A sink that writes COPY TO's lines.
class copy_out final : public db::sink
{
public:
    copy_out(const db::copy_options& o, std::vector<bool> fq, const db::zone* tz) : m_o(o), m_fq(std::move(fq)), m_tz(tz) {}
    std::string bytes;
    void columns(const std::vector<std::string>& names, const std::vector<db::type_ref>&) override
    {
        if (m_o.header)
            db::copy_header(names, m_o, bytes);
    }
    bool rows(const db::batch& b) override
    {
        std::vector<db::type_ref> t;
        for (const auto& c : b.cols)
            t.push_back(c.type);
        for (uint16_t r = 0; r < b.rows; ++r)
        {
            std::vector<db::datum> v;
            std::unique_ptr<bool[]> n(new bool[b.cols.size() + 1]);
            for (size_t c = 0; c < b.cols.size(); ++c)
            {
                v.push_back(b.cols[c].values[r]);
                n[c] = b.cols[c].null(r);
            }
            const std::unique_ptr<bool[]> fq(new bool[m_fq.size() + 1]);
            for (size_t c = 0; c < m_fq.size(); ++c)
                fq[c] = m_fq[c];
            db::copy_row_text(t, v, std::span<const bool>(n.get(), b.cols.size()), m_o,
                              std::span<const bool>(fq.get(), m_fq.size()), m_tz, bytes);
        }
        return true;
    }
    void when_writable(std::function<void()> resume) override { resume(); }

private:
    db::copy_options m_o;
    std::vector<bool> m_fq;
    const db::zone* m_tz;
};

bool copy_options_for(const std::string& sql, bool from, db::copy_options& o, std::string& state)
{
    std::vector<ast::statement_ptr> stmts;
    ast::parse_error pe;
    if (!ast::parse(sql, stmts, pe))
    {
        state = pe.sqlstate;
        return false;
    }
    const auto& cs = static_cast<const ast::copy_statement&>(*stmts[0]);
    db::db_error err;
    if (!db::copy_options_of(cs.options, from, o, err))
    {
        state = err.sqlstate;
        return false;
    }
    return true;
}

TEST_CASE("COPY FROM STDIN and COPY TO STDOUT read and write as Postgres does")
{
    for (const double w : {0.0, 0.3})
    {
        fixture f(w);
        const db::relation_desc* rel = f.view->relation(db::public_namespace, "cp");
        REQUIRE(rel);
        int wrong = 0;
        for (const copy_case& c : copy_cases)
        {
            const bool from = std::string_view(c.dir) == "from";
            std::string got;
            db::copy_options o;
            std::string state;
            const std::string sql = from ? std::string("COPY cp FROM STDIN") + (*c.options ? std::string(" WITH ") + c.options : "")
                                         : std::string("COPY (") + c.data + ") TO STDOUT" + (*c.options ? std::string(" WITH ") + c.options : "");
            if (!copy_options_for(sql, from, o, state))
                got = "ERROR " + state;
            else if (from)
            {
                REQUIRE(f.run("DELETE FROM cp").starts_with("DELETE"));
                // INSERT INTO cp over a copy_source, as the planner makes it.
                db::plan pl;
                auto m = std::make_unique<db::modify_node>(db::node_kind::insert);
                db::plan_options po;
                po.bind = &f.bcx;
                db::plan_error perr;
                REQUIRE(db::target_of(*rel, po, m->table, perr));
                auto src = std::make_unique<db::copy_source_node>();
                src->options = o;
                src->relation = "cp";
                for (size_t k = 0; k < rel->columns.size(); ++k)
                {
                    src->out.push_back(rel->columns[k].type);
                    src->names.push_back(rel->columns[k].name);
                    m->columns.push_back(static_cast<uint16_t>(k));
                    const auto has = [&](const std::vector<std::string>& v) {
                        return std::find(v.begin(), v.end(), rel->columns[k].name) != v.end();
                    };
                    src->force_not_null.push_back(has(o.force_not_null));
                    src->force_null.push_back(has(o.force_null));
                }
                m->defaults.resize(rel->columns.size());
                m->children.push_back(std::move(src));
                pl.root = std::move(m);
                pl.tag = "COPY";
                auto t = f.mgr.begin(1, {});
                collect out(&f.utc);
                db::eval_context cx{nullptr, &f.utc, 1000, 1};
                cx.host = &f.host;
                db::statement_run sr(pl, *t, {}, cx, db::exec_options{}, out);
                bool done = false;
                db::db_error result;
                sr.start([&](db::db_error e, uint64_t) {
                    done = true;
                    result = std::move(e);
                });
                // The data in two CopyData messages, cut in the middle of a line.
                const std::string_view data = c.data;
                sr.copy_data(data.substr(0, data.size() / 2));
                f.settle();
                sr.copy_data(data.substr(data.size() / 2));
                f.settle();
                sr.copy_done();
                f.settle();
                REQUIRE(done);
                if (result)
                {
                    t->rollback();
                    got = "ERROR " + result.sqlstate;
                }
                else
                {
                    bool committed = false;
                    t->commit([&](db::db_error, uint64_t) { committed = true; });
                    f.settle();
                    REQUIRE(committed);
                    got = f.run("SELECT * FROM cp ORDER BY id");
                }
            }
            else
            {
                std::vector<ast::statement_ptr> stmts;
                ast::parse_error pe;
                REQUIRE(ast::parse(c.data, stmts, pe));
                std::unique_ptr<db::query> q;
                db::bind_error be;
                REQUIRE_MESSAGE(db::bind(*stmts[0], f.bcx, q, be), be.message);
                db::plan_options po;
                po.bind = &f.bcx;
                db::plan pl;
                db::plan_error perr;
                REQUIRE(db::make_plan(*q, po, pl, perr));
                std::vector<bool> fq;
                for (const std::string& name : pl.names)
                    fq.push_back(std::find(o.force_quote.begin(), o.force_quote.end(), name) != o.force_quote.end());
                copy_out out(o, fq, &f.utc);
                auto t = f.mgr.begin(1, {});
                db::eval_context cx{nullptr, &f.utc, 1000, 1};
                db::statement_run sr(pl, *t, {}, cx, db::exec_options{}, out);
                bool done = false;
                sr.start([&](db::db_error, uint64_t) { done = true; });
                f.settle();
                REQUIRE(done);
                t->rollback();
                got = out.bytes;
            }
            if (got != c.want)
            {
                ++wrong;
                std::printf("%s %s\n  data: %s\n  want: %s\n  got:  %s\n", c.dir, c.options, c.data, c.want, got.c_str());
            }
        }
        CHECK(wrong == 0);
    }
}

TEST_CASE("a sort past work_mem spills sorted runs and merges them into the same order")
{
    for (const double w : {0.0, 0.3})
    {
        fixture f(w);
        const std::string q = "SELECT g, (g * 7919) % 3001 FROM generate_series(1, 3000) g ORDER BY (g * 7919) % 3001 DESC, g";
        const std::string in_memory = f.run(q);
        f.work_mem = 16 << 10;
        const uint64_t before = db::spill_bytes_written();
        CHECK(f.run(q) == in_memory);
        CHECK(db::spill_bytes_written() > before);
        CHECK(in_memory.substr(0, 9) == "1913|3000");
    }
}

TEST_CASE("sequences give each value once, from blocks reserved before they are given; tables without a key have row ids")
{
    for (const double w : {0.0, 0.3})
    {
        fixture f(w);
        const std::string seq = std::to_string(f.seq_oid);
        CHECK(f.run("INSERT INTO s (v) VALUES ('a'), ('b') RETURNING id, v") == "INSERT 0 2\n1|a\n2|b");
        CHECK(f.run("SELECT currval(" + seq + "), lastval()") == "2|2");
        CHECK(f.run("SELECT nextval(" + seq + ")") == "3");
        // The first block reserved 32 values before the first was given: its state says 33.
        {
            auto snap = f.store.latest();
            db::row_view rv;
            db::step st = db::step::wait;
            while ((st = f.store.get(snap, f.seq_tree, "", rv, [] {})) == db::step::wait)
                f.settle();
            REQUIRE(st == db::step::row);
            int64_t next = 0;
            REQUIRE(db::read_sequence_state(rv.bytes, next));
            CHECK(next == 33);
        }
        // No value goes out before the commit of its block is through: a fresh tree waits, then starts at 1.
        {
            db::block_allocator a2(f.store);
            db::sequence_desc d;
            int64_t v = 0;
            db::db_error e;
            bool ready = false;
            CHECK(a2.next(987654, d, "fresh", v, e, [&] { ready = true; }) == db::block_allocator::answer::wait);
            CHECK_FALSE(ready);   // the block's commit is still on its way
            CHECK(a2.next(987654, d, "fresh", v, e, [] {}) == db::block_allocator::answer::wait);
            f.settle();
            CHECK(ready);
            CHECK(a2.next(987654, d, "fresh", v, e, [] {}) == db::block_allocator::answer::ok);
            CHECK(v == 1);
        }
        CHECK(f.run("SELECT setval(" + seq + ", 30)") == "30");
        CHECK(f.run("INSERT INTO s (v) VALUES ('c') RETURNING id") == "INSERT 0 1\n31");
        CHECK(f.run("SELECT nextval(" + seq + ") FROM generate_series(1, 9)") ==
              "32\n33\n34\n35\n36\n37\n38\n39\n40");
        CHECK(f.run("SELECT nextval(" + seq + ")") == "ERROR 2200H");
        CHECK(f.run("SELECT setval(" + seq + ", 0)") == "ERROR 22003");
        CHECK(f.run("INSERT INTO nk VALUES (1, 'x'), (2, 'y'), (3, NULL)") == "INSERT 0 3");
        CHECK(f.run("UPDATE nk SET b = 'z' WHERE a = 2 RETURNING a, b") == "UPDATE 1\n2|z");
        CHECK(f.run("DELETE FROM nk WHERE b IS NULL") == "DELETE 1");
        CHECK(f.run("SELECT * FROM nk") == "1|x\n2|z");
        CHECK(f.run("SELECT current_setting('work_mem'), current_setting('nope', true)") == "64MB|NULL");
        // A batch needs more values than a block holds: the evaluation goes on at the row that waited, so every
        // value is used once and the insert ends.
        CHECK(f.run("INSERT INTO s2 (v) SELECT 'x' FROM generate_series(1, 600)") == "INSERT 0 600");
        CHECK(f.run("SELECT count(*), min(id), max(id), count(DISTINCT id) FROM s2") == "600|1|600|600");
    }
}

TEST_CASE("a sequence drawn fast reserves growing blocks: 10000 values in a few commits, each value once")
{
    fixture f(0);
    db::block_allocator a(f.store);
    db::sequence_desc d;
    int64_t want = 1, waits = 0;
    while (want <= 10000)
    {
        int64_t v = 0;
        db::db_error e;
        const auto r = a.next(987655, d, "load", v, e, [] {});
        REQUIRE(r != db::block_allocator::answer::error);
        if (r == db::block_allocator::answer::wait)
        {
            ++waits;
            f.settle();
            continue;
        }
        REQUIRE(v == want);
        ++want;
    }
    CHECK(waits <= 10);
}

TEST_CASE("statements answer as Postgres does while reads wait for their pages") { run_all(0.3); }

TEST_CASE("a window's PARTITION BY and ORDER BY read SQL99's way: a number is a constant, a bare name an input column")
{
    fixture f(0);
    CHECK(f.run("SELECT g, row_number() OVER (ORDER BY 2, g DESC) FROM generate_series(1, 3) g ORDER BY g") ==
          "1|3\n2|2\n3|1");
    CHECK(f.run("SELECT -g AS g, row_number() OVER (ORDER BY g) FROM generate_series(1, 3) g ORDER BY 2") ==
          "-1|1\n-2|2\n-3|3");
    CHECK(f.run("SELECT g, count(*) OVER (PARTITION BY 1) FROM generate_series(1, 2) g ORDER BY g") == "1|2\n2|2");
    // The statement's own ORDER BY keeps SQL92's: 1 is its first column.
    CHECK(f.run("SELECT -g AS g FROM generate_series(1, 3) g ORDER BY g") == "-3\n-2\n-1");
}

TEST_CASE("a date past timestamp's range is refused where it becomes one, and timestamp + interval checks its sums")
{
    fixture f(0);
    // A constant folded while planning carries the stage in its message, so the SQLSTATE alone is compared.
    const auto state = [&](const char* sql) { const std::string r = f.run(sql); return r.substr(0, r.find(' ', 6)); };
    CHECK(f.run("SELECT '294276-12-31'::date::timestamp") == "294276-12-31 00:00:00");
    CHECK(state("SELECT '294277-01-01'::date::timestamp") == "ERROR 22008");
    CHECK(state("SELECT '5000000-01-01'::date::timestamptz") == "ERROR 22008");
    CHECK(state("SELECT '5000000-01-01'::date + time '01:00'") == "ERROR 22008");
    CHECK(state("SELECT '5000000-01-01'::date + interval '1 day'") == "ERROR 22008");
    CHECK(state("SELECT to_char('5000000-01-01'::date, 'YYYY')") == "ERROR 22008");
    CHECK(state("SELECT timestamp '2000-01-01' + interval '2147483647 days'") == "ERROR 22008");
}

TEST_CASE("statement_timeout ends a sublink's work inside one batch, not after it")
{
    fixture f(0);
    f.timeout_us = 200'000;
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(f.run("SELECT (SELECT count(*) FROM generate_series(1, 400000000) g WHERE g % 7 = 0)") == "ERROR 57014");
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(3));
}

TEST_CASE("a TimeZone offset past tzcode's bounds is refused, not wrapped")
{
    db::zone z;
    CHECK(db::dt::load_zone("+05:30", z));
    CHECK_FALSE(db::dt::load_zone("+4294967297", z));
    CHECK_FALSE(db::dt::load_zone("-1:99", z));
}

TEST_CASE("statement_timeout ends numeric math inside its call, not after the batch of calls")
{
    fixture f(0);
    // power, exp and ln at 1000 digits cost ~17 ms a row in Release since 1539b0348 (power alone was 0.36 s), so a
    // batch of 256 rows checked only after its calls runs ~4.4 s past the timeout.
    f.timeout_us = 300'000;
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(f.run("SELECT sum(power(round(g, 1000), 1.5) + exp(round(g / 100.0, 1000)) + ln(round(g, 1000))) "
                "FROM generate_series(1, 256) g") == "ERROR 57014");
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(3));
    // factorial(20000) costs ~0.6 s a call, so it looks at the deadline inside its own loop.
    const auto t1 = std::chrono::steady_clock::now();
    CHECK(f.run("SELECT sum(length(factorial(20000 + g)::text)) FROM generate_series(1, 20) g") == "ERROR 57014");
    CHECK(std::chrono::steady_clock::now() - t1 < std::chrono::seconds(3));
    // And with no timeout the same math answers.
    f.timeout_us = 0;
    CHECK(f.run("SELECT power(round(2, 20), 0.5)") == "1.41421356237309504880");
}

#include "runtime/sql/db_storage.h"
#include <filesystem>
#include <unistd.h>

namespace
{

// A Raft group stand-in this node does not lead: every proposal is refused as a follower refuses it.
struct refusing_log final : db::replicated_log
{
    bool propose(std::string, uint64_t&, uint64_t&, std::string& state, std::string& message) override
    {
        state = "25006";
        message = "cannot execute nextval() in a read-only transaction";
        return false;
    }
    bool propose_piece(std::string piece, char, uint64_t& index, uint64_t& term, std::string& state,
                       std::string& message) override
    {
        return propose(std::move(piece), index, term, state, message);
    }
    void checkpointed(uint64_t) override {}
    bool leads() const override { return false; }
    std::string leader() const override { return {}; }
    void read_index(std::function<void(bool)> done) override { done(false); }
};

}   // namespace

TEST_CASE("a block whose commit the node's Raft group refuses is answered with the group's refusal, not a full disk")
{
    char t[] = "/tmp/sqldb-seq-XXXXXX";
    const std::string root = ::mkdtemp(t);
    refusing_log log;
    {
        db::disk_store s;
        db::disk_store::options o;
        o.dir = root + "/db";
        o.cache_bytes = 4u << 20;
        o.replicated = &log;
        std::string why;
        REQUIRE_MESSAGE(s.open(o, nullptr, why), why);
        db::block_allocator a(s);
        int64_t v = 0;
        db::db_error e;
        CHECK(a.next_row_id(4242, v, e, [] {}) == db::block_allocator::answer::error);
        CHECK(e.sqlstate == "25006");
        CHECK(e.message.find("disk is full") == std::string::npos);
    }
    std::filesystem::remove_all(root);
}
