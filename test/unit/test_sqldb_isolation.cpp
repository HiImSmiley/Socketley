#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

// The isolation cases of sqldb_isolation_specs.inc, run against the transaction layer over the in-memory store and
// over disk_store, and compared with the transcripts Postgres gave for them.  A small statement runner over db_txn and db_locks stands in for the executor:
// it reads each step with sql_parse, takes Postgres' table lock of the statement, then its snapshot, and locks each
// row before it changes it, as Postgres does.

#include <coroutine>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include "runtime/sql/db_keys.h"
#include "runtime/sql/db_storage.h"
#include "runtime/sql/db_txn.h"
#include "shared/sql/sql_parse.h"
#include "sqldb_mem_store.h"

using namespace socketley::sql::db;
namespace ast = socketley::sql::ast;

// GCC 15 at -O3 without LTO takes the temporaries of the runner's `auto [..] = co_await` for uninitialized.
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"

#include "sqldb_isolation_specs.inc"

namespace
{

// The table's tree in the store the case runs on.
tree_id table_t = 50;

// ── coroutines over the callback API ────────────────────────────────────────

// A coroutine that runs at once; awaiting it waits for its end.
struct task
{
    struct promise_type
    {
        std::coroutine_handle<> next;
        task get_return_object() { return task{std::coroutine_handle<promise_type>::from_promise(*this)}; }
        std::suspend_never initial_suspend() noexcept { return {}; }
        auto final_suspend() noexcept
        {
            struct resume_next
            {
                bool await_ready() noexcept { return false; }
                std::coroutine_handle<> await_suspend(std::coroutine_handle<promise_type> h) noexcept
                {
                    return h.promise().next ? h.promise().next : std::noop_coroutine();
                }
                void await_resume() noexcept {}
            };
            return resume_next{};
        }
        void return_void() {}
        void unhandled_exception() { std::terminate(); }
    };
    bool await_ready() { return done(); }
    void await_suspend(std::coroutine_handle<> c) { h.promise().next = c; }
    void await_resume() {}
    std::coroutine_handle<promise_type> h;
    explicit task(std::coroutine_handle<promise_type> x) : h(x) {}
    task(task&& o) noexcept : h(std::exchange(o.h, {})) {}
    task& operator=(task&& o) noexcept
    {
        if (h)
            h.destroy();
        h = std::exchange(o.h, {});
        return *this;
    }
    ~task()
    {
        if (h)
            h.destroy();
    }
    bool done() const { return !h || h.done(); }
};

// Awaits one callback of a function that may call it at once or later.
template <class R>
struct callback
{
    template <class F>
    callback(F f) : start(std::move(f))
    {
    }
    std::function<void(std::function<void(R)>)> start;
    R result{};
    bool done = false, sync = false;
    std::coroutine_handle<> h;
    bool await_ready() { return false; }
    bool await_suspend(std::coroutine_handle<> c)
    {
        h = c;
        sync = true;
        start([this](R r) {
            result = std::move(r);
            done = true;
            if (!sync)
                h.resume();
        });
        sync = false;
        return !done;
    }
    R await_resume() { return std::move(result); }
};

std::string key_of(int64_t k)
{
    std::string s;
    keys::put_int(s, k);
    return s;
}

int64_t key_int(std::string_view key)
{
    keys::reader r(key);
    int64_t v = 0;
    REQUIRE(r.take_int(v));
    return v;
}

struct row
{
    int64_t k;
    int64_t v;
};

// A WHERE of the forms the cases use: none, k = n, v = n, v > n, v < n.
struct predicate
{
    char column = 0;   // 0 for none
    std::string op;
    int64_t value = 0;
    bool test(const row& r) const
    {
        if (!column)
            return true;
        const int64_t x = column == 'k' ? r.k : r.v;
        return op == "=" ? x == value : op == ">" ? x > value : op == "<" ? x < value : false;
    }
};

int64_t int_of(const ast::expr& e)
{
    REQUIRE(e.kind == ast::expr_kind::constant);
    return std::stoll(static_cast<const ast::constant&>(e).value);
}

predicate predicate_of(const ast::expr_ptr& where)
{
    predicate p;
    if (!where)
        return p;
    REQUIRE(where->kind == ast::expr_kind::op);
    const auto& o = static_cast<const ast::op_expr&>(*where);
    REQUIRE(o.left->kind == ast::expr_kind::column);
    p.column = static_cast<const ast::column_ref&>(*o.left).fields[0][0];
    p.op = o.op;
    p.value = int_of(*o.right);
    return p;
}

// SET v = n | v + n | v - n, from the old row.
int64_t assign(const ast::expr& e, const row& r)
{
    if (e.kind == ast::expr_kind::constant)
        return int_of(e);
    REQUIRE(e.kind == ast::expr_kind::op);
    const auto& o = static_cast<const ast::op_expr&>(e);
    const int64_t n = int_of(*o.right);
    return o.op == "+" ? r.v + n : o.op == "-" ? r.v - n : r.v * n;
}

struct world;

struct session
{
    uint64_t id;
    std::shared_ptr<txn> t;
    bool block = false;
    uint64_t lock_timeout = 0;
    std::optional<task> running;
    std::string result;
    uint64_t ended = 0;   // the order it ended in
};

struct world
{
    test::mem_store mem;
    std::string dir;
    std::unique_ptr<disk_store> disk;
    store* st = &mem;
    lock_manager locks;
    uint64_t clock = 1000;
    std::unique_ptr<txn_manager> mgr;
    std::map<std::string, session> sessions;
    uint64_t ended = 0;

    world(double wait, bool on_disk) : mem(7)
    {
        mem.wait_chance = wait;
        if (on_disk)
        {
            char t[] = "/tmp/sqldb-iso-XXXXXX";
            dir = ::mkdtemp(t);
            disk = std::make_unique<disk_store>();
            disk_store::options o;
            o.dir = dir + "/db";
            o.cache_bytes = 4u << 20;
            std::string why;
            REQUIRE_MESSAGE(disk->open(o, nullptr, why), why);
            st = disk.get();
        }
        mgr = std::make_unique<txn_manager>(*st, locks, txn_manager::options{uint64_t{1} << 30, [this] { return clock; }});
    }
    ~world()
    {
        sessions.clear();
        mgr.reset();
        if (disk)
        {
            disk->close();
            disk.reset();
            std::filesystem::remove_all(dir);
        }
    }

    // The table with its first rows, made as DDL makes it: a tree and its rows in one commit.
    void setup(const std::vector<std::pair<int64_t, int64_t>>& rows)
    {
        table_t = disk ? disk->new_tree() : 50;
        if (!disk)
        {
            for (const auto& [k, v] : rows)
                mem.seed(table_t, key_of(k), std::to_string(v));
            return;
        }
        socketley::sql::db::commit c;
        c.created = {table_t};
        for (const auto& [k, v] : rows)
            c.changes.push_back(change{table_t, key_of(k), std::to_string(v)});
        bool ok = false, called = false;
        std::vector<socketley::sql::db::commit> one;
        one.push_back(std::move(c));
        disk->commit(std::move(one), [&](bool r, std::vector<uint64_t>) { ok = r, called = true; });
        REQUIRE(called);
        REQUIRE(ok);
    }

    size_t pending()
    {
        if (disk)
        {
            disk->tick();
            return 0;
        }
        return mem.run_pending();
    }

    // Runs what waits until nothing does; time goes on by a round, so lock timeouts shorter than one fire.
    void settle()
    {
        for (int round = 0; round < 2; ++round)
        {
            for (int i = 0; i < 100000 && pending() > 0; ++i)
            {
            }
            clock += 300;
            mgr->tick();
        }
        for (int i = 0; i < 100000 && pending() > 0; ++i)
        {
        }
    }
};

callback<txn::lock_outcome> lock_row(txn& t, int64_t k, row_mode m, lock_wait w)
{
    return {[&t, k, m, w](auto done) { t.lock_row(table_t, key_of(k), m, w, std::move(done)); }};
}

callback<db_error> lock_table(txn& t, table_mode m, lock_wait w)
{
    return {[&t, m, w](auto done) { t.lock_table(table_t, m, w, std::move(done)); }};
}

callback<std::pair<db_error, uint64_t>> commit_of(txn& t)
{
    return {[&t](auto done) {
        t.commit([done = std::move(done)](db_error e, uint64_t ts) mutable { done(std::make_pair(std::move(e), ts)); });
    }};
}

// The rows of t as the transaction sees them, in key order; nullopt on an error.
callback<std::optional<std::vector<row>>> rows_of(txn& t)
{
    return {[&t](auto done) {
        std::shared_ptr<txn_cursor> c = t.scan(table_t, {}, false);
        auto out = std::make_shared<std::vector<row>>();
        auto pull = std::make_shared<std::function<void()>>();
        *pull = [c, out, pull, done]() mutable {
            for (;;)
            {
                std::string_view k, r;
                const step s = c->next(k, r);
                if (s == step::wait)
                    return;
                // Resetting `pull` destroys this lambda, so what it needs after goes out of it first.
                if (s == step::error)
                {
                    auto d = std::move(done);
                    *pull = nullptr;
                    return d(std::nullopt);
                }
                if (s == step::end)
                {
                    auto d = std::move(done);
                    auto res = std::move(*out);
                    *pull = nullptr;
                    return d(std::move(res));
                }
                out->push_back({key_int(k), std::stoll(std::string(r))});
            }
        };
        // A store may call `ready` at once, and the scan may have ended in it.
        c->when_ready([pull] {
            if (*pull)
                (*pull)();
        });
        if (*pull)
            (*pull)();
    }};
}

callback<std::pair<step, std::string>> get_of(txn& t, int64_t k)
{
    return {[&t, k](auto done) {
        auto again = std::make_shared<std::function<void()>>();
        *again = [&t, k, again, done]() mutable {
            std::string out;
            const step s = t.get(table_t, key_of(k), out, [again] {
                if (*again)
                    (*again)();
            });
            if (s == step::wait)
                return;
            auto d = std::move(done);
            *again = nullptr;
            d(std::make_pair(s, std::move(out)));
        };
        (*again)();
    }};
}

callback<lock_status> advisory(world& w, session& s, int64_t key, bool session_level, lock_wait wait)
{
    return {[&w, &s, key, session_level, wait](auto done) {
        const std::string k = key_of(key);
        lock_request r;
        r.owner = s.id;
        r.kind = lock_kind::advisory;
        r.tree = 1;
        r.key = k;
        r.mode = static_cast<uint8_t>(advisory_mode::exclusive);
        r.session = session_level;
        r.wait = wait;
        r.deadline_ms = s.lock_timeout ? w.clock + s.lock_timeout : 0;
        auto d = std::make_shared<std::function<void(lock_status)>>(std::move(done));
        const lock_status st = w.locks.acquire(r, [d](lock_status x) { (*d)(x); });
        if (st != lock_status::waiting)
            (*d)(st);
    }};
}

std::string format_rows(const std::vector<row>& rows, bool both)
{
    if (rows.empty())
        return "(none)";
    std::string out;
    for (const row& r : rows)
    {
        if (!out.empty())
            out += ",";
        out += both ? std::to_string(r.k) + "|" + std::to_string(r.v) : std::to_string(r.v);
    }
    return out;
}

std::string error_of(const db_error& e) { return "ERROR " + e.sqlstate; }

row_mode row_mode_of(ast::locking::strength s)
{
    switch (s)
    {
    case ast::locking::strength::update: return row_mode::update;
    case ast::locking::strength::no_key_update: return row_mode::no_key_update;
    case ast::locking::strength::share: return row_mode::share;
    case ast::locking::strength::key_share: return row_mode::key_share;
    }
    return row_mode::update;
}

lock_wait wait_of(ast::locking::wait w)
{
    return w == ast::locking::wait::nowait ? lock_wait::nowait : w == ast::locking::wait::skip_locked ? lock_wait::skip
                                                                                                         : lock_wait::block;
}

// The body of a SELECT, UPDATE, DELETE or INSERT inside a transaction; "" on success with `out` set.
task dml(world& w, session& s, const ast::statement& st, std::string& out, bool& failed)
{
    txn& t = *s.t;
    failed = false;
    const auto fail = [&](const db_error& e) {
        out = error_of(e);
        failed = true;
    };
    if (st.kind == ast::stmt_kind::select)
    {
        const ast::select_stmt& q = *static_cast<const ast::select_statement&>(st).select;
        // SELECT pg_advisory_...(n) with no FROM.
        if (q.from.empty())
        {
            const auto& f = static_cast<const ast::func_call&>(*q.targets[0].value);
            const std::string& name = f.name.parts.back();
            const int64_t key = int_of(*f.args[0]);
            if (name == "pg_advisory_unlock")
            {
                std::string k = key_of(key);
                out = w.locks.unlock_advisory(s.id, 1, k, advisory_mode::exclusive) ? "t" : "f";
                co_return;
            }
            const bool tries = name == "pg_try_advisory_lock";
            const bool xact = name == "pg_advisory_xact_lock";
            const lock_status ls = co_await advisory(w, s, key, !xact, tries ? lock_wait::nowait : lock_wait::block);
            if (tries)
                out = ls == lock_status::granted ? "t" : "f";
            else if (ls == lock_status::granted)
                out = "";
            else if (ls == lock_status::deadlock)
                fail(db_error{"40P01", "deadlock detected"});
            else
                fail(db_error{"55P03", "canceling statement due to lock timeout"});
            co_return;
        }
        const bool locking = !q.locks.empty();
        if (db_error e = co_await lock_table(t, locking ? table_mode::row_share : table_mode::access_share, lock_wait::block))
        {
            fail(e);
            co_return;
        }
        if (db_error e = t.statement_begin())
        {
            fail(e);
            co_return;
        }
        const predicate p = predicate_of(q.where);
        const auto* first = q.targets[0].value.get();
        const bool sum = first->kind == ast::expr_kind::func;
        const bool both = q.targets.size() == 2;
        std::vector<row> rows;
        if (p.column == 'k' && p.op == "=")
        {
            auto [st2, r] = co_await get_of(t, p.value);
            if (st2 == step::error)
            {
                fail(t.read_error());
                co_return;
            }
            if (st2 == step::row)
                rows.push_back({p.value, std::stoll(r)});
        }
        else
        {
            auto all = co_await rows_of(t);
            if (!all)
            {
                fail(t.read_error());
                co_return;
            }
            for (const row& r : *all)
                if (p.test(r))
                    rows.push_back(r);
        }
        if (locking)
        {
            std::vector<row> kept;
            for (const row& r : rows)
            {
                const auto o = co_await lock_row(t, r.k, row_mode_of(q.locks[0].s), wait_of(q.locks[0].w));
                using K = txn::lock_outcome::kind;
                if (o.k == K::error)
                {
                    fail(o.err);
                    co_return;
                }
                if (o.k == K::ok)
                    kept.push_back({r.k, std::stoll(o.row)});
                else if (o.k == K::changed)
                {
                    // READ COMMITTED tests the newer row against the WHERE again.
                    const row n{r.k, std::stoll(o.row)};
                    if (p.test(n))
                        kept.push_back(n);
                }
            }
            rows = std::move(kept);
        }
        t.statement_end();
        if (sum)
        {
            int64_t total = 0;
            for (const row& r : rows)
                total += r.v;
            out = rows.empty() ? "NULL" : std::to_string(total);
        }
        else
            out = format_rows(rows, both);
        co_return;
    }
    if (db_error e = co_await lock_table(t, table_mode::row_exclusive, lock_wait::block))
    {
        fail(e);
        co_return;
    }
    if (db_error e = t.statement_begin())
    {
        fail(e);
        co_return;
    }
    if (st.kind == ast::stmt_kind::insert)
    {
        const auto& ins = static_cast<const ast::insert_statement&>(st);
        const auto& vals = ins.source->values[0];
        const int64_t k = int_of(*vals[0]), v = int_of(*vals[1]);
        db_error e = co_await callback<db_error>{[&t, k, v](auto done) {
            t.insert(table_t, key_of(k), std::to_string(v), std::move(done));
        }};
        t.statement_end();
        if (e)
            fail(e);
        else
            out = "INSERT 0 1";
        co_return;
    }
    const bool update = st.kind == ast::stmt_kind::update;
    const ast::expr_ptr& where =
        update ? static_cast<const ast::update_statement&>(st).where : static_cast<const ast::delete_statement&>(st).where;
    const predicate p = predicate_of(where);
    std::vector<row> candidates;
    if (p.column == 'k' && p.op == "=")
    {
        auto [st2, r] = co_await get_of(t, p.value);
        if (st2 == step::error)
        {
            fail(t.read_error());
            co_return;
        }
        if (st2 == step::row)
            candidates.push_back({p.value, std::stoll(r)});
    }
    else
    {
        auto all = co_await rows_of(t);
        if (!all)
        {
            fail(t.read_error());
            co_return;
        }
        for (const row& r : *all)
            if (p.test(r))
                candidates.push_back(r);
    }
    int n = 0;
    for (const row& r : candidates)
    {
        const auto o = co_await lock_row(t, r.k, update ? row_mode::no_key_update : row_mode::update, lock_wait::block);
        using K = txn::lock_outcome::kind;
        if (o.k == K::error)
        {
            fail(o.err);
            co_return;
        }
        if (o.k == K::gone || o.k == K::skipped)
            continue;
        const row now{r.k, std::stoll(o.row)};
        if (o.k == K::changed && !p.test(now))
            continue;
        db_error e = update ? t.put(table_t, key_of(r.k),
                                    std::to_string(assign(*static_cast<const ast::update_statement&>(st).set[0].value, now)))
                            : t.erase(table_t, key_of(r.k));
        if (e)
        {
            fail(e);
            co_return;
        }
        ++n;
    }
    t.statement_end();
    out = std::string(update ? "UPDATE " : "DELETE ") + std::to_string(n);
}

task run(world& w, session& s, std::string sql)
{
    std::vector<ast::statement_ptr> v;
    ast::parse_error pe;
    REQUIRE(ast::parse(sql, v, pe));
    REQUIRE(v.size() == 1);
    const ast::statement& st = *v[0];
    std::string out;
    switch (st.kind)
    {
    case ast::stmt_kind::transaction:
    {
        const auto& tx = static_cast<const ast::transaction_statement&>(st);
        using T = ast::transaction_statement::type;
        if (tx.t == T::begin || tx.t == T::start)
        {
            txn_options o;
            o.lock_timeout_ms = s.lock_timeout;
            o.read_only = tx.access == ast::transaction_statement::rw::read_only;
            db_error e;
            if (!tx.isolation.empty() && !isolation_of(tx.isolation, o.level, e))
            {
                out = error_of(e);
                break;
            }
            if (!s.block)
            {
                s.t = w.mgr->begin(s.id, o);
                s.block = true;
            }
            out = "BEGIN";
        }
        else if (tx.t == T::commit)
        {
            if (s.t)
            {
                const bool aborted = s.t->aborted();
                auto [e, ts] = co_await commit_of(*s.t);
                out = e ? error_of(e) : aborted ? "ROLLBACK" : "COMMIT";
            }
            else
                out = "COMMIT";
            s.t.reset();
            s.block = false;
        }
        else if (tx.t == T::rollback)
        {
            if (s.t)
                s.t->rollback();
            s.t.reset();
            s.block = false;
            out = "ROLLBACK";
        }
        else if (tx.t == T::savepoint)
            out = s.t ? (s.t->savepoint(tx.savepoint) ? "ERROR" : "SAVEPOINT") : "ERROR 25P01";
        else if (tx.t == T::release)
        {
            const db_error e = s.t->release(tx.savepoint);
            out = e ? error_of(e) : "RELEASE";
        }
        else if (tx.t == T::rollback_to)
        {
            const db_error e = s.t->rollback_to(tx.savepoint);
            out = e ? error_of(e) : "ROLLBACK";
        }
        break;
    }
    case ast::stmt_kind::set:
    {
        const auto& set = static_cast<const ast::set_statement&>(st);
        if (set.name == "lock_timeout")
        {
            s.lock_timeout = static_cast<uint64_t>(std::stoll(static_cast<const ast::constant&>(*set.values[0]).value));
            if (s.t)
                s.t->set_lock_timeout(s.lock_timeout);
        }
        out = "SET";
        break;
    }
    default:
    {
        const bool implicit = !s.block;
        if (implicit)
        {
            txn_options o;
            o.lock_timeout_ms = s.lock_timeout;
            s.t = w.mgr->begin(s.id, o);
        }
        else if (s.t->aborted())
        {
            out = "ERROR 25P02";
            break;
        }
        bool failed = false;
        co_await dml(w, s, st, out, failed);
        if (implicit)
        {
            if (failed)
                s.t->rollback();
            else
            {
                auto [e, ts] = co_await commit_of(*s.t);
                if (e)
                    out = error_of(e);
            }
            s.t.reset();
        }
        break;
    }
    }
    s.result = out;
    s.ended = ++w.ended;
}

// LOCK TABLE is no statement kind of the tree; it is read from its words.
std::optional<std::pair<table_mode, bool>> lock_table_of(std::string_view sql)
{
    if (!sql.starts_with("LOCK TABLE"))
        return std::nullopt;
    static const std::pair<const char*, table_mode> modes[] = {
        {"ACCESS SHARE", table_mode::access_share}, {"ROW SHARE", table_mode::row_share},
        {"ROW EXCLUSIVE", table_mode::row_exclusive}, {"SHARE UPDATE EXCLUSIVE", table_mode::share_update_exclusive},
        {"SHARE ROW EXCLUSIVE", table_mode::share_row_exclusive}, {"ACCESS EXCLUSIVE", table_mode::access_exclusive},
        {"EXCLUSIVE", table_mode::exclusive}, {"SHARE", table_mode::share}};
    const size_t in = sql.find(" IN ");
    for (const auto& [name, m] : modes)
        if (sql.substr(in + 4).starts_with(name))
            return std::make_pair(m, sql.ends_with("NOWAIT"));
    return std::nullopt;
}

task run_lock_table(world& w, session& s, table_mode m, bool nowait)
{
    (void)w;
    if (!s.block)
        s.result = "ERROR 25P01";
    else if (s.t->aborted())
        s.result = "ERROR 25P02";
    else
    {
        const db_error e = co_await lock_table(*s.t, m, nowait ? lock_wait::nowait : lock_wait::block);
        s.result = e ? error_of(e) : "LOCK TABLE";
    }
    s.ended = ++w.ended;
}

std::string transcript(const char* spec, double wait, bool on_disk)
{
    world w(wait, on_disk);
    std::istringstream in(spec);
    std::string line, out;
    uint64_t next_id = 1;
    while (std::getline(in, line))
    {
        if (line.empty())
            continue;
        if (line.starts_with("setup:"))
        {
            std::istringstream kv(line.substr(6));
            std::string p;
            std::vector<std::pair<int64_t, int64_t>> rows;
            while (kv >> p)
            {
                const size_t eq = p.find('=');
                rows.emplace_back(std::stoll(p.substr(0, eq)), std::stoll(p.substr(eq + 1)));
            }
            w.setup(rows);
            continue;
        }
        if (line.starts_with("pg:"))
            continue;
        const size_t colon = line.find(": ");
        const std::string name = line.substr(0, colon), sql = line.substr(colon + 2);
        auto [it, fresh] = w.sessions.try_emplace(name);
        session& s = it->second;
        if (fresh)
            s.id = next_id++;
        REQUIRE_FALSE((s.running && !s.running->done()));
        std::vector<std::string> waiting_before;
        for (auto& [n, x] : w.sessions)
            if (x.running && !x.running->done())
                waiting_before.push_back(n);
        const uint64_t mark = w.ended;
        if (auto lt = lock_table_of(sql))
            s.running.emplace(run_lock_table(w, s, lt->first, lt->second));
        else
            s.running.emplace(run(w, s, sql));
        w.settle();
        out += name + ": " + sql + " -> " + (s.running->done() ? s.result : std::string("<waiting>")) + "\n";
        // Those that ended in this round, in the order they ended.
        std::vector<std::pair<uint64_t, std::string>> done;
        for (const std::string& n : waiting_before)
        {
            session& x = w.sessions[n];
            if (n != name && x.running->done() && x.ended > mark)
                done.emplace_back(x.ended, n);
        }
        std::sort(done.begin(), done.end());
        for (const auto& [order, n] : done)
            out += n + ": <done> -> " + w.sessions[n].result + "\n";
    }
    for (auto& [n, x] : w.sessions)
        REQUIRE(((!x.running) || x.running->done()));
    // The table as a fresh transaction reads it.
    auto t = w.mgr->begin(999, txn_options{});
    REQUIRE_FALSE(t->statement_begin());
    std::vector<row> rows;
    auto c = t->scan(table_t, {}, false);
    for (;;)
    {
        std::string_view k, r;
        bool woke = false;
        c->when_ready([&woke] { woke = true; });
        const step st = c->next(k, r);
        if (st == step::end)
            break;
        if (st == step::wait)
        {
            w.pending();
            continue;
        }
        rows.push_back({key_int(k), std::stoll(std::string(r))});
    }
    out += "final: " + format_rows(rows, true);
    t->rollback();
    w.sessions.clear();
    return out;
}

std::string trimmed(std::string_view s)
{
    while (!s.empty() && (s.front() == '\n' || s.front() == ' '))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == '\n' || s.back() == ' '))
        s.remove_suffix(1);
    return std::string(s);
}

}   // namespace

TEST_CASE("every isolation case ends as it ended in Postgres")
{
    for (const iso_case& c : iso_cases)
        for (const double wait : {0.0, 0.4})
        {
            INFO(c.name << " (in memory, reads wait " << wait << ")");
            const std::string want = trimmed(c.expect);
            REQUIRE_FALSE(want.empty());
            CHECK(transcript(c.spec, wait, false) == want);
        }
}

TEST_CASE("over disk_store too, every isolation case ends as it ended in Postgres")
{
    for (const iso_case& c : iso_cases)
    {
        INFO(c.name << " (disk_store)");
        CHECK(transcript(c.spec, 0.0, true) == trimmed(c.expect));
    }
}
