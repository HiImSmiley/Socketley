#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "runtime/sql/db_txn.h"
#include "shared/sql/sql_parse.h"
#include "sqldb_mem_store.h"

using namespace socketley::sql::db;
namespace ast = socketley::sql::ast;
using outcome = txn::lock_outcome::kind;

namespace
{

constexpr tree_id T = 50;

// A result that comes later, once the store's pending work ran.
template <class V>
struct later
{
    std::shared_ptr<std::optional<V>> v = std::make_shared<std::optional<V>>();
    auto fn()
    {
        return [v = v](V x) { *v = std::move(x); };
    }
    bool ready() const { return v->has_value(); }
    V& operator*() { return **v; }
    V* operator->() { return &**v; }
};

struct env
{
    test::mem_store st;
    lock_manager locks;
    uint64_t clock = 1000;
    txn_manager mgr;

    explicit env(double wait = 0.0, uint64_t max_tx = uint64_t{1} << 30, uint32_t seed = 1)
        : st(seed), mgr(st, locks, txn_manager::options{max_tx, [this] { return clock; }})
    {
        st.wait_chance = wait;
    }

    std::shared_ptr<txn> begin(uint64_t session, isolation lvl = isolation::read_committed, bool ro = false)
    {
        txn_options o;
        o.level = lvl;
        o.read_only = ro;
        auto t = mgr.begin(session, o);
        REQUIRE_FALSE(t->statement_begin());
        return t;
    }

    void pump() { st.run_pending(); }

    // The row as `t` reads it; nullopt for none.
    std::optional<std::string> read(txn& t, std::string_view key, tree_id tree = T)
    {
        for (int i = 0; i < 1000; ++i)
        {
            std::string row;
            bool woke = false;
            const step s = t.get(tree, key, row, [&woke] { woke = true; });
            if (s == step::row)
                return row;
            if (s == step::end)
                return std::nullopt;
            REQUIRE(s == step::wait);
            pump();
            REQUIRE(woke);
        }
        FAIL("a read that never ends");
        return std::nullopt;
    }

    std::vector<std::pair<std::string, std::string>> scan(txn& t, std::string_view from = {}, bool reverse = false)
    {
        std::vector<std::pair<std::string, std::string>> out;
        auto c = t.scan(T, from, reverse);
        bool woke = false;
        c->when_ready([&woke] { woke = true; });
        for (int i = 0; i < 100000; ++i)
        {
            std::string_view k, r;
            const step s = c->next(k, r);
            if (s == step::end)
                return out;
            if (s == step::wait)
            {
                woke = false;
                pump();
                REQUIRE(woke);
                continue;
            }
            REQUIRE(s == step::row);
            out.emplace_back(std::string(k), std::string(r));
        }
        FAIL("a scan that never ends");
        return out;
    }

    later<txn::lock_outcome> lock(txn& t, std::string_view key, row_mode m = row_mode::no_key_update,
                                  lock_wait w = lock_wait::block)
    {
        later<txn::lock_outcome> l;
        t.lock_row(T, key, m, w, l.fn());
        pump();
        return l;
    }

    later<db_error> insert(txn& t, std::string key, std::string row, bool fresh = false)
    {
        later<db_error> l;
        t.insert(T, std::move(key), std::move(row), l.fn(), false, fresh);
        pump();
        return l;
    }

    later<std::pair<db_error, uint64_t>> commit(txn& t)
    {
        later<std::pair<db_error, uint64_t>> l;
        t.commit([v = l.v](db_error e, uint64_t ts) { *v = std::make_pair(std::move(e), ts); });
        pump();
        return l;
    }

    // An UPDATE of one row by key, as a statement of its own: lock, then put the given value.
    void update(txn& t, std::string_view key, std::string value)
    {
        auto l = lock(t, key);
        REQUIRE(l.ready());
        REQUIRE(l->k != outcome::error);
        REQUIRE_FALSE(t.put(T, key, std::move(value)));
    }
};

}   // namespace

TEST_CASE("own changes are seen at once, others' after their commit, by a newer snapshot")
{
    for (const double wait : {0.0, 0.5})
    {
        env e(wait);
        e.st.seed(T, "a", "1");
        auto t1 = e.begin(1);
        auto t2 = e.begin(2);
        e.update(*t1, "a", "2");
        REQUIRE(e.insert(*t1, "b", "9").ready());
        CHECK(e.read(*t1, "a") == "2");
        CHECK(e.read(*t2, "a") == "1");
        CHECK(e.read(*t2, "b") == std::nullopt);
        auto c = e.commit(*t1);
        REQUIRE(c.ready());
        CHECK_FALSE(c->first);
        CHECK(c->second > 0);
        // READ COMMITTED's next statement sees it; its current one does not.
        CHECK(e.read(*t2, "a") == "1");
        t2->statement_end();
        REQUIRE_FALSE(t2->statement_begin());
        CHECK(e.read(*t2, "a") == "2");
        CHECK(e.read(*t2, "b") == "9");
        REQUIRE(e.st.commits().size() == 1);
        CHECK(e.st.commits()[0].changes.size() == 2);
    }
}

TEST_CASE("REPEATABLE READ keeps its snapshot, and its update of a row changed since ends with 40001")
{
    env e;
    e.st.seed(T, "a", "1");
    e.st.seed(T, "b", "1");
    auto rr = e.begin(1, isolation::repeatable_read);
    CHECK(e.read(*rr, "a") == "1");
    auto w = e.begin(2);
    e.update(*w, "a", "2");
    REQUIRE(e.commit(*w).ready());
    rr->statement_end();
    REQUIRE_FALSE(rr->statement_begin());
    CHECK(e.read(*rr, "a") == "1");
    // An unchanged row it may lock; the changed one not.
    CHECK(e.lock(*rr, "b")->k == outcome::ok);
    auto l = e.lock(*rr, "a");
    REQUIRE(l.ready());
    CHECK(l->k == outcome::error);
    CHECK(l->err.sqlstate == "40001");
    CHECK(l->err.message == "could not serialize access due to concurrent update");
    CHECK(rr->aborted());
    std::string row;
    CHECK(rr->get(T, "a", row, nullptr) == step::error);
    CHECK(rr->statement_begin().sqlstate == "25P02");
    auto c = e.commit(*rr);
    CHECK(rr->rolled_back());
}

TEST_CASE("a second writer waits for the first; READ COMMITTED then reads the newer row, REPEATABLE READ ends")
{
    for (const isolation lvl : {isolation::read_committed, isolation::repeatable_read})
        for (const double wait : {0.0, 0.5})
        {
            env e(wait);
            e.st.seed(T, "a", "10");
            auto t1 = e.begin(1);
            auto t2 = e.begin(2, lvl);
            CHECK(e.read(*t2, "a") == "10");
            e.update(*t1, "a", "11");
            auto l = e.lock(*t2, "a");
            CHECK_FALSE(l.ready());
            CHECK(e.locks.waiting(2));
            auto c = e.commit(*t1);
            REQUIRE(c.ready());
            e.pump();
            REQUIRE(l.ready());
            if (lvl == isolation::read_committed)
            {
                CHECK(l->k == outcome::changed);
                CHECK(l->row == "11");
            }
            else
                CHECK(l->err.sqlstate == "40001");
        }
    // A first writer that rolls back leaves the row as it was.
    env e;
    e.st.seed(T, "a", "10");
    auto t1 = e.begin(1);
    auto t2 = e.begin(2, isolation::repeatable_read);
    e.update(*t1, "a", "11");
    auto l = e.lock(*t2, "a");
    t1->rollback();
    e.pump();
    REQUIRE(l.ready());
    CHECK(l->k == outcome::ok);
    CHECK(l->row == "10");
}

TEST_CASE("a row deleted by a newer commit is gone for READ COMMITTED")
{
    env e;
    e.st.seed(T, "a", "1");
    auto t1 = e.begin(1);
    auto t2 = e.begin(2);
    REQUIRE(e.lock(*t1, "a")->k == outcome::ok);
    REQUIRE_FALSE(t1->erase(T, "a"));
    auto l = e.lock(*t2, "a");
    e.commit(*t1);
    e.pump();
    REQUIRE(l.ready());
    CHECK(l->k == outcome::gone);
    e.st.seed(T, "b", "1");
    auto rr = e.begin(3, isolation::repeatable_read);
    CHECK(e.read(*rr, "b") == "1");
    auto t4 = e.begin(4);
    REQUIRE(e.lock(*t4, "b")->k == outcome::ok);
    REQUIRE_FALSE(t4->erase(T, "b"));
    e.commit(*t4);
    CHECK(e.lock(*rr, "b")->err.message == "could not serialize access due to concurrent delete");
}

TEST_CASE("an insert locks its key: a committed or concurrent row under it is a duplicate")
{
    env e(0.3);
    e.st.seed(T, "a", "1");
    auto t1 = e.begin(1);
    auto dup = e.insert(*t1, "a", "2");
    REQUIRE(dup.ready());
    CHECK(dup->sqlstate == "23505");
    // Aborted, it let its locks go at the error, as Postgres does.
    CHECK(e.locks.targets() == 0);
    auto t2 = e.begin(2);
    auto t3 = e.begin(3);
    REQUIRE(e.insert(*t2, "k", "x").ready());
    auto waiting = e.insert(*t3, "k", "y");
    CHECK_FALSE(waiting.ready());
    e.commit(*t2);
    e.pump();
    REQUIRE(waiting.ready());
    CHECK(waiting->sqlstate == "23505");
    // When the first inserter rolls back, the second goes in.
    auto t4 = e.begin(4);
    auto t5 = e.begin(5);
    REQUIRE(e.insert(*t4, "m", "x").ready());
    auto second = e.insert(*t5, "m", "y");
    t4->rollback();
    e.pump();
    REQUIRE(second.ready());
    CHECK_FALSE(*second);
    REQUIRE_FALSE(e.commit(*t5)->first);
    CHECK(e.st.now(T, "m") == "y");
    // Deleting and inserting the same key in one transaction is fine.
    auto t6 = e.begin(6);
    REQUIRE(e.lock(*t6, "a")->k == outcome::ok);
    REQUIRE_FALSE(t6->erase(T, "a"));
    CHECK_FALSE(*e.insert(*t6, "a", "3"));
    CHECK(e.read(*t6, "a") == "3");
}

TEST_CASE("a fresh key (a new row id) goes in without a lock or a look for a committed row")
{
    env e(0.3);
    auto t1 = e.begin(1);
    for (int i = 0; i < 100; ++i)
    {
        auto r = e.insert(*t1, "r" + std::to_string(i), "v", true);
        REQUIRE(r.ready());
        REQUIRE_FALSE(*r);
    }
    CHECK(e.locks.targets() == 0);
    REQUIRE_FALSE(e.commit(*t1)->first);
    CHECK(e.st.now(T, "r42") == "v");
}

TEST_CASE("a unique index refuses a second entry of the same key columns")
{
    env e;
    constexpr tree_id ix = 60;
    e.st.seed(ix, "u1|pk1", "");
    auto t1 = e.begin(1);
    later<db_error> a;
    t1->check_unique(ix, "u1|", a.fn());
    e.pump();
    REQUIRE(a.ready());
    CHECK(a->sqlstate == "23505");
    auto t2 = e.begin(2);
    later<db_error> b;
    t2->check_unique(ix, "u2|", b.fn());
    e.pump();
    REQUIRE(b.ready());
    CHECK_FALSE(*b);
    REQUIRE_FALSE(t2->put(ix, "u2|pk2", ""));
    later<db_error> c;
    t2->check_unique(ix, "u2|", c.fn());
    e.pump();
    CHECK(c->sqlstate == "23505");
    // Its own deletion of the old entry makes room.
    auto t3 = e.begin(3);
    REQUIRE_FALSE(t3->erase(ix, "u1|pk1"));
    later<db_error> d;
    t3->check_unique(ix, "u1|", d.fn());
    e.pump();
    CHECK_FALSE(*d);
}

TEST_CASE("savepoints: ROLLBACK TO drops what came after and its locks, RELEASE keeps it, an error is undone")
{
    env e;
    e.st.seed(T, "a", "1");
    e.st.seed(T, "b", "1");
    auto t = e.begin(1);
    e.update(*t, "a", "2");
    REQUIRE_FALSE(t->savepoint("s1"));
    e.update(*t, "b", "2");
    REQUIRE_FALSE(t->savepoint("s2"));
    REQUIRE_FALSE(t->put(T, "c", "3"));
    REQUIRE_FALSE(t->release("s2"));
    CHECK(e.read(*t, "c") == "3");
    REQUIRE_FALSE(t->rollback_to("s1"));
    CHECK(e.read(*t, "a") == "2");
    CHECK(e.read(*t, "b") == "1");
    CHECK(e.read(*t, "c") == std::nullopt);
    // b's lock went with the savepoint, a's stayed.
    auto other = e.begin(2);
    CHECK(e.lock(*other, "b", row_mode::update, lock_wait::nowait)->k == outcome::ok);
    CHECK(e.lock(*other, "a", row_mode::update, lock_wait::nowait)->err.sqlstate == "55P03");
    other->rollback();
    // An error inside a savepoint leaves the transaction usable after ROLLBACK TO.
    REQUIRE_FALSE(t->savepoint("s3"));
    CHECK(e.insert(*t, "a", "x")->sqlstate == "23505");
    CHECK(t->aborted());
    CHECK(t->put(T, "z", "1").sqlstate == "25P02");
    CHECK(t->release("s3").sqlstate == "25P02");
    REQUIRE_FALSE(t->rollback_to("s3"));
    CHECK_FALSE(t->aborted());
    CHECK(t->rollback_to("nope").sqlstate == "3B001");
    REQUIRE(t->aborted());
    REQUIRE_FALSE(t->rollback_to("s1"));
    REQUIRE_FALSE(e.commit(*t)->first);
    CHECK(e.st.now(T, "a") == "2");
    CHECK(e.st.now(T, "b") == "1");
}

TEST_CASE("a write set past --max-tx-bytes ends with 54000")
{
    env e(0.0, 200);
    auto t = e.begin(1);
    db_error err;
    int n = 0;
    for (; n < 100 && !err; ++n)
        err = t->put(T, "k" + std::to_string(n), std::string(20, 'x'));
    CHECK(err.sqlstate == "54000");
    CHECK(n < 10);
    CHECK(t->aborted());
}

TEST_CASE("--max-tx-bytes bounds the open transactions' write sets together, by the memory each new key holds")
{
    // Each new key costs its entry (~450 bytes) besides its bytes, so 2000 bytes take four keys of 20, not fifty.
    env e(0.0, 2000);
    auto a = e.begin(1);
    for (int n = 0; n < 3; ++n)
        REQUIRE_FALSE(a->put(T, "a" + std::to_string(n), std::string(20, 'x')));
    auto b = e.begin(2);
    REQUIRE_FALSE(b->put(T, "b0", std::string(20, 'x')));
    // Each alone is under the bound, the two together are not: the second writer ends.
    CHECK(b->put(T, "b1", std::string(20, 'x')).sqlstate == "54000");
    CHECK(b->aborted());
    b->rollback();
    // A committed or rolled back write set gives its memory back; writing the same key again adds only its bytes.
    REQUIRE_FALSE(e.commit(*a)->first);
    auto c = e.begin(3);
    for (int n = 0; n < 10; ++n)
        REQUIRE_FALSE(c->put(T, "c", std::string(20, 'x')));
    for (int n = 0; n < 2; ++n)
        REQUIRE_FALSE(c->put(T, "c" + std::to_string(n), std::string(20, 'x')));
}

TEST_CASE("past the version store's bound the oldest snapshot ends with 72000, and no other")
{
    env e;
    e.st.seed(T, "a", "0");
    e.st.bound = 4000;
    auto old = e.begin(1, isolation::repeatable_read);
    CHECK(e.read(*old, "a") == "0");
    auto newer = e.begin(2, isolation::repeatable_read);
    CHECK(e.read(*newer, "a") == "0");
    // Younger than min_snapshot_ms, no snapshot is ended however far the store is past its bound.
    for (int i = 1; i <= 50; ++i)
    {
        auto w = e.begin(3);
        e.update(*w, "a", std::string(100, static_cast<char>('a' + i % 26)));
        REQUIRE_FALSE(e.commit(*w)->first);
    }
    REQUIRE(e.st.retained_bytes() > e.st.bound);
    CHECK(e.mgr.snapshots_ended() == 0);
    e.clock += txn_manager::min_snapshot_ms;
    // A writer commits against the long snapshots until the versions they hold pass the bound.
    for (int i = 1; i <= 200 && e.mgr.snapshots_ended() == 0; ++i)
    {
        auto w = e.begin(3);
        e.update(*w, "a", std::string(100, static_cast<char>('a' + i % 26)));
        REQUIRE_FALSE(e.commit(*w)->first);
    }
    CHECK(e.mgr.snapshots_ended() >= 1);
    CHECK(e.st.retained_bytes() <= e.st.bound);
    std::string row;
    CHECK(old->get(T, "a", row, nullptr) == step::error);
    CHECK(old->read_error().sqlstate == "72000");
    CHECK(old->read_error().message == "snapshot too old: the version store reached its bound");
    CHECK(old->statement_begin().sqlstate == "25P02");
    // Neither a savepoint brings it back nor does the newer snapshot go while the store is within its bound.
    CHECK(old->rollback_to("x").sqlstate == "3B001");
    CHECK(e.st.open_snapshots() <= 1);
    old->rollback();
    CHECK(old->rolled_back());

    // The ended transaction's next step says 72000, once.
    env f;
    f.st.seed(T, "a", "0");
    f.st.bound = 1000;
    auto ro = f.begin(1, isolation::repeatable_read);
    CHECK(f.read(*ro, "a") == "0");
    f.clock += txn_manager::min_snapshot_ms;
    for (int i = 0; i < 50 && f.mgr.snapshots_ended() == 0; ++i)
    {
        auto w = f.begin(2);
        f.update(*w, "a", std::string(100, 'x'));
        f.commit(*w);
    }
    REQUIRE(f.mgr.snapshots_ended() == 1);
    auto l = f.lock(*ro, "a");
    REQUIRE(l.ready());
    CHECK(l->err.sqlstate == "72000");
    CHECK(f.lock(*ro, "a")->err.sqlstate == "25P02");
}

TEST_CASE("past the bound a reader outside the transactions holding the oldest version ends no transaction")
{
    env e;
    e.st.seed(T, "a", "0");
    e.st.bound = 1000;
    std::optional<snapshot> reader(e.st.latest());
    auto t = e.begin(1, isolation::repeatable_read);
    CHECK(e.read(*t, "a") == "0");
    e.clock += txn_manager::min_snapshot_ms;
    for (int i = 0; i < 50; ++i)
    {
        auto w = e.begin(2);
        e.update(*w, "a", std::string(100, 'x'));
        REQUIRE_FALSE(e.commit(*w)->first);
    }
    REQUIRE(e.st.retained_bytes() > e.st.bound);
    // Ending the transaction would free nothing the reader does not hold as well.
    CHECK(e.mgr.snapshots_ended() == 0);
    CHECK(e.read(*t, "a") == "0");
    // Once the reader goes, the transaction holds the oldest version and the bound ends it.
    reader.reset();
    e.mgr.tick();
    CHECK(e.mgr.snapshots_ended() == 1);
}

TEST_CASE("a scan whose snapshot ends at the bound reads no further: 72000 once, and no newer snapshot after")
{
    env e;
    for (int i = 0; i < 20; ++i)
        e.st.seed(T, "k" + std::to_string(10 + i), "0");
    e.st.bound = 4000;
    // A statement half way through its scan, as a reader of a large table waiting for its next page is.
    auto r = e.begin(1);
    auto c = r->scan(T, {}, false);
    std::string_view k, row;
    REQUIRE(c->next(k, row) == step::row);
    REQUIRE(c->next(k, row) == step::row);
    e.clock += txn_manager::min_snapshot_ms;
    for (int i = 1; i <= 200 && e.mgr.snapshots_ended() == 0; ++i)
    {
        auto w = e.begin(2);
        e.update(*w, "k" + std::to_string(10 + i % 20), std::string(100, static_cast<char>('a' + i % 26)));
        REQUIRE_FALSE(e.commit(*w)->first);
    }
    REQUIRE(e.mgr.snapshots_ended() == 1);
    // Its versions may be gone: the scan stops with 72000 rather than read a newer state or freed pages.
    CHECK(c->next(k, row) == step::error);
    CHECK(r->read_error().sqlstate == "72000");
    // A second scan of the same statement (a subquery) takes no snapshot of its own.
    auto again = r->scan(T, {}, false);
    CHECK(again->next(k, row) == step::error);
    CHECK(r->snapshot_ts() == 0);
    // Heard once: the next statement is told the transaction is aborted.
    CHECK(r->statement_begin().sqlstate == "25P02");
    r->rollback();
}

TEST_CASE("a lock wait ends at lock_timeout with 55P03, a cycle of waits with 40P01")
{
    env e;
    e.st.seed(T, "a", "1");
    e.st.seed(T, "b", "1");
    auto t1 = e.begin(1);
    auto t2 = e.begin(2);
    t2->set_lock_timeout(100);
    REQUIRE(e.lock(*t1, "a")->k == outcome::ok);
    auto l = e.lock(*t2, "a");
    CHECK_FALSE(l.ready());
    e.clock += 99;
    e.mgr.tick();
    CHECK_FALSE(l.ready());
    e.clock += 1;
    e.mgr.tick();
    REQUIRE(l.ready());
    CHECK(l->err.sqlstate == "55P03");
    CHECK(l->err.message == "canceling statement due to lock timeout");
    t2->rollback();

    auto t3 = e.begin(3);
    REQUIRE(e.lock(*t3, "b")->k == outcome::ok);
    auto w1 = e.lock(*t1, "b");
    CHECK_FALSE(w1.ready());
    auto w3 = e.lock(*t3, "a");
    REQUIRE(w3.ready());
    CHECK(w3->err.sqlstate == "40P01");
    t3->rollback();
    e.pump();
    REQUIRE(w1.ready());
    CHECK(w1->k == outcome::ok);
}

TEST_CASE("table locks: DDL's ACCESS EXCLUSIVE holds off readers until commit, NOWAIT says 55P03")
{
    env e;
    auto ddl = e.begin(1);
    later<db_error> a;
    ddl->lock_table(T, table_mode::access_exclusive, lock_wait::block, a.fn());
    REQUIRE(a.ready());
    CHECK_FALSE(*a);
    auto reader = e.begin(2);
    later<db_error> b, c;
    reader->lock_table(T, table_mode::access_share, lock_wait::nowait, b.fn());
    REQUIRE(b.ready());
    CHECK(b->sqlstate == "55P03");
    CHECK(b->message == "could not obtain lock on relation");
    auto r2 = e.begin(3);
    r2->lock_table(T, table_mode::access_share, lock_wait::block, c.fn());
    CHECK_FALSE(c.ready());
    e.commit(*ddl);
    REQUIRE(c.ready());
    CHECK_FALSE(*c);
}

TEST_CASE("DDL is transactional: trees and catalog rows come with the commit and go with a rollback")
{
    env e;
    constexpr tree_id catalog = catalog_tree;
    auto t1 = e.begin(1);
    const tree_id made = t1->create_tree();
    REQUIRE_FALSE(t1->put(catalog, "table:t", std::to_string(made)));
    REQUIRE_FALSE(t1->put(made, "1", "row"));
    auto t2 = e.begin(2);
    CHECK(e.read(*t2, "table:t", catalog) == std::nullopt);
    CHECK(e.read(*t1, "1", made) == "row");
    // A table made inside a savepoint goes with ROLLBACK TO.
    REQUIRE_FALSE(t1->savepoint("s"));
    const tree_id gone = t1->create_tree();
    REQUIRE_FALSE(t1->put(catalog, "table:u", std::to_string(gone)));
    REQUIRE_FALSE(t1->rollback_to("s"));
    CHECK(e.read(*t1, "table:u", catalog) == std::nullopt);
    REQUIRE_FALSE(e.commit(*t1)->first);
    REQUIRE(e.st.commits().size() == 1);
    CHECK(e.st.commits()[0].created == std::vector<tree_id>{made});
    t2->statement_end();
    REQUIRE_FALSE(t2->statement_begin());
    CHECK(e.read(*t2, "table:t", catalog) == std::to_string(made));
    CHECK(e.read(*t2, "1", made) == "row");

    // DROP TABLE in a transaction that rolls back leaves the table.
    auto t3 = e.begin(3);
    REQUIRE_FALSE(t3->drop_tree(made));
    REQUIRE_FALSE(t3->erase(catalog, "table:t"));
    CHECK(e.read(*t3, "1", made) == std::nullopt);
    t3->rollback();
    auto t4 = e.begin(4);
    CHECK(e.read(*t4, "1", made) == "row");
    // Made and dropped in one transaction: the commit names neither.
    auto t5 = e.begin(5);
    const tree_id brief = t5->create_tree();
    REQUIRE_FALSE(t5->put(brief, "x", "y"));
    REQUIRE_FALSE(t5->drop_tree(brief));
    REQUIRE_FALSE(t5->put(catalog, "table:v", "none"));
    REQUIRE_FALSE(e.commit(*t5)->first);
    CHECK(e.st.commits().back().created.empty());
    CHECK(e.st.commits().back().dropped.empty());
    CHECK(e.st.commits().back().changes.size() == 1);
}

TEST_CASE("a commit that changes a tree an earlier commit dropped fails alone with 40001 and never reaches the store")
{
    // A plan made before a DROP wrote to the dropped tree; the disk store took that commit as damage and refused all later ones.
    env e;
    auto t1 = e.begin(1);
    const tree_id made = t1->create_tree();
    REQUIRE_FALSE(e.commit(*t1)->first);
    auto writer = e.begin(2);
    REQUIRE_FALSE(writer->put(made, "1", "row"));
    auto dropper = e.begin(3);
    REQUIRE_FALSE(dropper->drop_tree(made));
    REQUIRE_FALSE(e.commit(*dropper)->first);
    const size_t before = e.st.commits().size();
    auto c = e.commit(*writer);
    REQUIRE(c.ready());
    CHECK(c->first.sqlstate == "40001");
    CHECK(writer->finished());
    CHECK(e.st.commits().size() == before);
    auto next = e.begin(4);
    REQUIRE_FALSE(next->put(T, "k", "v"));
    CHECK_FALSE(e.commit(*next)->first);
    CHECK(e.st.commits().size() == before + 1);
}

TEST_CASE("a scan merges own inserts and deletes over the snapshot, both ways")
{
    for (const double wait : {0.0, 0.5})
    {
        env e(wait);
        for (const char* k : {"b", "d", "f", "h"})
            e.st.seed(T, k, std::string("s") + k);
        auto t = e.begin(1);
        REQUIRE_FALSE(t->put(T, "a", "own-a"));
        REQUIRE_FALSE(t->put(T, "d", "own-d"));
        REQUIRE_FALSE(t->erase(T, "f"));
        REQUIRE_FALSE(t->put(T, "g", "own-g"));
        const auto fwd = e.scan(*t);
        const std::vector<std::pair<std::string, std::string>> want = {
            {"a", "own-a"}, {"b", "sb"}, {"d", "own-d"}, {"g", "own-g"}, {"h", "sh"}};
        CHECK(fwd == want);
        auto rev = e.scan(*t, {}, true);
        CHECK(rev == std::vector<std::pair<std::string, std::string>>(want.rbegin(), want.rend()));
        CHECK(e.scan(*t, "c").front().first == "d");
        const auto down = e.scan(*t, "e", true);
        REQUIRE(down.size() == 3);
        CHECK(down.front().first == "d");
    }
}

TEST_CASE("a full disk fails the commit with 53100 and lets its locks go; a read-only transaction writes nothing")
{
    env e;
    e.st.seed(T, "a", "1");
    auto t = e.begin(1);
    e.update(*t, "a", "2");
    e.st.fail_next_commit = true;
    auto c = e.commit(*t);
    REQUIRE(c.ready());
    CHECK(c->first.sqlstate == "53100");
    CHECK(e.st.now(T, "a") == "1");
    auto t2 = e.begin(2);
    CHECK(e.lock(*t2, "a", row_mode::update, lock_wait::nowait)->k == outcome::ok);
    t2->rollback();

    auto ro = e.begin(3, isolation::read_committed, true);
    CHECK(ro->put(T, "x", "1").sqlstate == "25006");
    auto ro2 = e.begin(4, isolation::read_committed, true);
    CHECK(e.lock(*ro2, "a", row_mode::update)->err.sqlstate == "25006");
    CHECK(e.lock(*e.begin(5, isolation::read_committed, true), "a", row_mode::share)->k == outcome::ok);
}

TEST_CASE("SERIALIZABLE is refused with 0A000 in all four forms, never run as REPEATABLE READ")
{
    // The isolation names each form gives, read from the parser's trees as the session will read them.
    std::vector<std::string> names;
    std::vector<ast::statement_ptr> v;
    ast::parse_error pe;
    REQUIRE(ast::parse("BEGIN ISOLATION LEVEL SERIALIZABLE; START TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY;"
                       "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE;"
                       "SET default_transaction_isolation = 'serializable';"
                       "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL SERIALIZABLE",
                       v, pe));
    for (const auto& s : v)
    {
        if (s->kind == ast::stmt_kind::transaction)
            names.push_back(static_cast<const ast::transaction_statement&>(*s).isolation);
        else
        {
            const auto& set = static_cast<const ast::set_statement&>(*s);
            if (set.transaction)
                names.push_back(set.transaction->isolation);
            else
                names.push_back(static_cast<const ast::constant&>(*set.values[0]).value);
        }
    }
    // The startup parameter's value as a client sends it.
    names.push_back("SERIALIZABLE");
    REQUIRE(names.size() == 6);
    for (const std::string& n : names)
    {
        INFO(n);
        isolation lvl = isolation::read_committed;
        db_error err;
        CHECK_FALSE(isolation_of(n, lvl, err));
        CHECK(err.sqlstate == "0A000");
        CHECK(err.message == "SERIALIZABLE is not supported yet; use REPEATABLE READ or READ COMMITTED");
    }
    isolation lvl;
    db_error err;
    CHECK(isolation_of("repeatable read", lvl, err));
    CHECK(lvl == isolation::repeatable_read);
    CHECK(isolation_of("READ_COMMITTED", lvl, err));
    CHECK(lvl == isolation::read_committed);
    CHECK(isolation_of("read uncommitted", lvl, err));
    CHECK(lvl == isolation::read_committed);
    CHECK_FALSE(isolation_of("sometimes", lvl, err));
    CHECK(err.sqlstate == "22023");
}

TEST_CASE("a transaction gone mid-wait leaves no lock and no waiter behind")
{
    env e;
    e.st.seed(T, "a", "1");
    auto t1 = e.begin(1);
    REQUIRE(e.lock(*t1, "a")->k == outcome::ok);
    {
        auto t2 = e.begin(2);
        auto l = e.lock(*t2, "a");
        CHECK(e.locks.waiting(2));
    }
    CHECK_FALSE(e.locks.waiting(2));
    t1.reset();
    CHECK(e.locks.targets() == 0);
    CHECK(e.mgr.live() == 0);
    CHECK(e.st.open_snapshots() == 0);
}
