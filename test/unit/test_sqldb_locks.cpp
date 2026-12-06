#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <map>
#include <random>
#include <string>
#include <tuple>
#include <vector>

#include "runtime/sql/db_locks.h"

using namespace socketley::sql::db;

namespace
{

lock_request row(uint64_t owner, std::string_view key, row_mode m, lock_wait w = lock_wait::block, uint32_t level = 0)
{
    lock_request r;
    r.owner = owner;
    r.kind = lock_kind::row;
    r.tree = 7;
    r.key = key;
    r.mode = static_cast<uint8_t>(m);
    r.wait = w;
    r.level = level;
    return r;
}

lock_request table(uint64_t owner, table_mode m, lock_wait w = lock_wait::block)
{
    lock_request r;
    r.owner = owner;
    r.kind = lock_kind::table;
    r.tree = 7;
    r.mode = static_cast<uint8_t>(m);
    r.wait = w;
    return r;
}

lock_request advisory(uint64_t owner, std::string_view key, advisory_mode m, bool session)
{
    lock_request r;
    r.owner = owner;
    r.kind = lock_kind::advisory;
    r.tree = 1;
    r.key = key;
    r.mode = static_cast<uint8_t>(m);
    r.session = session;
    return r;
}

struct seen
{
    std::vector<std::pair<int, lock_status>> log;
    lock_manager::done_fn as(int who)
    {
        return [this, who](lock_status s) { log.emplace_back(who, s); };
    }
};

}   // namespace

TEST_CASE("the conflict tables are Postgres'")
{
    // Table 13.2 of the Postgres documentation: X where the requested (row) and held (column) modes conflict.
    static const char* const tables[8] = {
        ".......X", "......XX", "....XXXX", "...XXXXX", "..XX.XXX", "..XXXXXX", ".XXXXXXX", "XXXXXXXX",
    };
    for (int a = 0; a < 8; ++a)
        for (int b = 0; b < 8; ++b)
        {
            INFO(a << " against " << b);
            CHECK(lock_conflicts(lock_kind::table, static_cast<uint8_t>(a), static_cast<uint8_t>(b)) == (tables[a][b] == 'X'));
        }
    // Table 13.3: FOR KEY SHARE, FOR SHARE, FOR NO KEY UPDATE, FOR UPDATE.
    static const char* const rows[4] = {"...X", "..XX", ".XXX", "XXXX"};
    for (int a = 0; a < 4; ++a)
        for (int b = 0; b < 4; ++b)
            CHECK(lock_conflicts(lock_kind::row, static_cast<uint8_t>(a), static_cast<uint8_t>(b)) == (rows[a][b] == 'X'));
    CHECK_FALSE(lock_conflicts(lock_kind::advisory, 0, 0));
    CHECK(lock_conflicts(lock_kind::advisory, 0, 1));
    CHECK(lock_conflicts(lock_kind::advisory, 1, 1));
}

TEST_CASE("a conflicting request waits in order and is granted when the holder goes")
{
    lock_manager m;
    seen s;
    CHECK(m.acquire(row(1, "a", row_mode::update), s.as(1)) == lock_status::granted);
    CHECK(m.acquire(row(2, "a", row_mode::update), s.as(2)) == lock_status::waiting);
    CHECK(m.acquire(row(3, "a", row_mode::share), s.as(3)) == lock_status::waiting);
    CHECK(m.acquire(row(4, "b", row_mode::update), s.as(4)) == lock_status::granted);
    CHECK(m.waiters() == 2);
    m.release_transaction(1);
    REQUIRE(s.log.size() == 1);
    CHECK(s.log[0] == std::make_pair(2, lock_status::granted));
    m.release_transaction(2);
    REQUIRE(s.log.size() == 2);
    CHECK(s.log[1] == std::make_pair(3, lock_status::granted));
    CHECK(m.holds(3, lock_kind::row, 7, "a", static_cast<uint8_t>(row_mode::share)));
    CHECK_FALSE(m.holds(3, lock_kind::row, 7, "a", static_cast<uint8_t>(row_mode::update)));
    m.release_transaction(3);
    m.release_transaction(4);
    CHECK(m.targets() == 0);
}

TEST_CASE("a weaker request queues behind a waiting stronger one; the holder's own upgrade does not")
{
    lock_manager m;
    seen s;
    CHECK(m.acquire(table(1, table_mode::access_share), s.as(1)) == lock_status::granted);
    CHECK(m.acquire(table(2, table_mode::access_exclusive), s.as(2)) == lock_status::waiting);
    // Compatible with the holder, but behind the waiting ACCESS EXCLUSIVE.
    CHECK(m.acquire(table(3, table_mode::access_share), s.as(3)) == lock_status::waiting);
    // Session 1 already holds the table: its next request is not held back by the queue.
    CHECK(m.acquire(table(1, table_mode::row_exclusive), s.as(1)) == lock_status::granted);
    m.release_transaction(1);
    REQUIRE(s.log.size() == 1);
    CHECK(s.log[0].first == 2);
    m.release_transaction(2);
    REQUIRE(s.log.size() == 2);
    CHECK(s.log[1].first == 3);
}

TEST_CASE("a weak table lock taken on the fast path is seen by a strong request, which then holds the path shut")
{
    lock_manager m;
    seen s;
    const auto weak = [](table_mode t) { return static_cast<uint8_t>(t); };
    const auto got = [&](int who) {
        for (const auto& [w, st] : s.log)
            if (w == who)
                return static_cast<int>(st);
        return -1;
    };
    const int granted = static_cast<int>(lock_status::granted);
    REQUIRE(m.acquire_fast(1, 7, weak(table_mode::row_exclusive), 0));
    REQUIRE(m.acquire_fast(2, 7, weak(table_mode::access_share), 0));
    CHECK(m.targets() == 0);
    CHECK(m.holds(1, lock_kind::table, 7, {}, weak(table_mode::access_share)));
    CHECK_FALSE(m.holds(2, lock_kind::table, 7, {}, weak(table_mode::row_exclusive)));
    // SHARE UPDATE EXCLUSIVE conflicts with no weak mode: granted beside them, and the path stays open.
    CHECK(m.acquire(table(3, table_mode::share_update_exclusive), s.as(3)) == lock_status::granted);
    CHECK(m.acquire_fast(4, 7, weak(table_mode::row_share), 0));
    // ACCESS EXCLUSIVE sees the fast holders and waits; while it waits, a weak request takes the slow path and queues.
    CHECK(m.acquire(table(5, table_mode::access_exclusive), s.as(5)) == lock_status::waiting);
    CHECK_FALSE(m.acquire_fast(6, 7, weak(table_mode::access_share), 0));
    CHECK(m.acquire(table(6, table_mode::access_share), s.as(6)) == lock_status::waiting);
    // A session already holding the table is let in past the queue, as before.
    CHECK_FALSE(m.acquire_fast(1, 7, weak(table_mode::access_share), 0));
    CHECK(m.acquire(table(1, table_mode::access_share), s.as(1)) == lock_status::granted);
    for (const uint64_t o : {1u, 2u, 3u, 4u})
        m.release_transaction(o);
    CHECK(got(5) == granted);
    CHECK(got(6) == -1);
    m.release_transaction(5);
    CHECK(got(6) == granted);
    m.release_transaction(6);
    // Nothing strong left: the fast path is open again, and another table is never held back.
    CHECK(m.acquire_fast(5, 7, weak(table_mode::row_exclusive), 0));
    CHECK(m.acquire_fast(5, 8, weak(table_mode::row_exclusive), 0));
    m.release_session(5);
    CHECK(m.targets() == 0);
    CHECK(m.list().empty());
}

TEST_CASE("NOWAIT and SKIP LOCKED do not wait")
{
    lock_manager m;
    seen s;
    CHECK(m.acquire(row(1, "a", row_mode::share), s.as(1)) == lock_status::granted);
    CHECK(m.acquire(row(2, "a", row_mode::share, lock_wait::nowait), s.as(2)) == lock_status::granted);
    CHECK(m.acquire(row(3, "a", row_mode::update, lock_wait::nowait), s.as(3)) == lock_status::busy);
    CHECK(m.acquire(row(3, "a", row_mode::no_key_update, lock_wait::skip), s.as(3)) == lock_status::busy);
    CHECK(m.acquire(row(3, "a", row_mode::key_share, lock_wait::nowait), s.as(3)) == lock_status::granted);
    CHECK(m.waiters() == 0);
    CHECK(s.log.empty());
}

TEST_CASE("waiting that would close a cycle is refused at once, of two and of three sessions")
{
    lock_manager m;
    seen s;
    CHECK(m.acquire(row(1, "a", row_mode::update), s.as(1)) == lock_status::granted);
    CHECK(m.acquire(row(2, "b", row_mode::update), s.as(2)) == lock_status::granted);
    CHECK(m.acquire(row(1, "b", row_mode::update), s.as(1)) == lock_status::waiting);
    CHECK(m.acquire(row(2, "a", row_mode::update), s.as(2)) == lock_status::deadlock);
    CHECK(m.waiting(1));
    CHECK_FALSE(m.waiting(2));
    m.release_transaction(2);
    REQUIRE(s.log.size() == 1);
    CHECK(s.log[0] == std::make_pair(1, lock_status::granted));
    m.release_transaction(1);

    CHECK(m.acquire(row(1, "a", row_mode::update), s.as(1)) == lock_status::granted);
    CHECK(m.acquire(row(2, "b", row_mode::update), s.as(2)) == lock_status::granted);
    CHECK(m.acquire(row(3, "c", row_mode::update), s.as(3)) == lock_status::granted);
    CHECK(m.acquire(row(1, "b", row_mode::update), s.as(1)) == lock_status::waiting);
    CHECK(m.acquire(row(2, "c", row_mode::update), s.as(2)) == lock_status::waiting);
    CHECK(m.acquire(row(3, "a", row_mode::update), s.as(3)) == lock_status::deadlock);
    // Through a chain: 4 waits for c, which 3 holds; 3 waiting for 4's d closes it.
    CHECK(m.acquire(row(4, "d", row_mode::update), s.as(4)) == lock_status::granted);
    CHECK(m.acquire(row(4, "c", row_mode::share), s.as(4)) == lock_status::waiting);
    CHECK(m.acquire(row(3, "d", row_mode::share), s.as(3)) == lock_status::deadlock);
}

TEST_CASE("a row lock compatible with its holders is taken past a waiter, as Postgres takes it")
{
    lock_manager m;
    seen s;
    CHECK(m.acquire(row(1, "a", row_mode::share), s.as(1)) == lock_status::granted);
    CHECK(m.acquire(row(2, "a", row_mode::update), s.as(2)) == lock_status::waiting);
    CHECK(m.acquire(row(3, "a", row_mode::share), s.as(3)) == lock_status::granted);
    m.release_transaction(1);
    CHECK(s.log.empty());
    m.release_transaction(3);
    REQUIRE(s.log.size() == 1);
    CHECK(s.log[0] == std::make_pair(2, lock_status::granted));
}

TEST_CASE("a wait ends at its deadline, or when it is cancelled, and lets those behind it go")
{
    lock_manager m;
    seen s;
    lock_request r = table(2, table_mode::access_exclusive);
    r.deadline_ms = 100;
    CHECK(m.acquire(table(1, table_mode::access_share), s.as(1)) == lock_status::granted);
    CHECK(m.acquire(r, s.as(2)) == lock_status::waiting);
    CHECK(m.acquire(table(3, table_mode::access_share), s.as(3)) == lock_status::waiting);
    CHECK(m.next_deadline() == 100);
    m.expire(99);
    CHECK(s.log.empty());
    m.expire(100);
    REQUIRE(s.log.size() == 2);
    CHECK(s.log[0] == std::make_pair(2, lock_status::timeout));
    // With the ACCESS EXCLUSIVE gone from the queue, the ACCESS SHARE behind it joins the holder.
    CHECK(s.log[1] == std::make_pair(3, lock_status::granted));
    CHECK(m.acquire(table(4, table_mode::access_exclusive), s.as(4)) == lock_status::waiting);
    m.cancel(4);
    CHECK(s.log.back() == std::make_pair(4, lock_status::canceled));
    CHECK(m.waiters() == 0);
}

TEST_CASE("ROLLBACK TO releases what was locked after the savepoint; RELEASE keeps it")
{
    lock_manager m;
    seen s;
    CHECK(m.acquire(row(1, "a", row_mode::update, lock_wait::block, 0), s.as(1)) == lock_status::granted);
    CHECK(m.acquire(row(1, "b", row_mode::update, lock_wait::block, 1), s.as(1)) == lock_status::granted);
    CHECK(m.acquire(row(1, "c", row_mode::update, lock_wait::block, 2), s.as(1)) == lock_status::granted);
    m.relevel(1, 2, 1);
    m.release_from_level(1, 1);
    CHECK(m.holds(1, lock_kind::row, 7, "a", static_cast<uint8_t>(row_mode::update)));
    CHECK_FALSE(m.holds(1, lock_kind::row, 7, "b", static_cast<uint8_t>(row_mode::update)));
    CHECK_FALSE(m.holds(1, lock_kind::row, 7, "c", static_cast<uint8_t>(row_mode::update)));
    // A lock taken again inside a savepoint that it was held before stays when the savepoint is rolled back.
    CHECK(m.acquire(row(1, "a", row_mode::update, lock_wait::block, 3), s.as(1)) == lock_status::granted);
    m.release_from_level(1, 3);
    CHECK(m.holds(1, lock_kind::row, 7, "a", static_cast<uint8_t>(row_mode::update)));
}

TEST_CASE("advisory locks count per session and outlive the transaction")
{
    lock_manager m;
    seen s;
    CHECK(m.acquire(advisory(1, "k", advisory_mode::exclusive, true), s.as(1)) == lock_status::granted);
    CHECK(m.acquire(advisory(1, "k", advisory_mode::exclusive, true), s.as(1)) == lock_status::granted);
    CHECK(m.acquire(advisory(1, "x", advisory_mode::exclusive, false), s.as(1)) == lock_status::granted);
    lock_request other = advisory(2, "k", advisory_mode::share, true);
    other.wait = lock_wait::nowait;
    CHECK(m.acquire(other, s.as(2)) == lock_status::busy);
    m.release_transaction(1);
    CHECK(m.holds(1, lock_kind::advisory, 1, "k", static_cast<uint8_t>(advisory_mode::exclusive)));
    CHECK_FALSE(m.holds(1, lock_kind::advisory, 1, "x", static_cast<uint8_t>(advisory_mode::exclusive)));
    CHECK(m.unlock_advisory(1, 1, "k", advisory_mode::exclusive));
    CHECK(m.acquire(other, s.as(2)) == lock_status::busy);
    CHECK(m.unlock_advisory(1, 1, "k", advisory_mode::exclusive));
    CHECK_FALSE(m.unlock_advisory(1, 1, "k", advisory_mode::exclusive));
    CHECK(m.acquire(other, s.as(2)) == lock_status::granted);
    CHECK(m.acquire(advisory(3, "k", advisory_mode::exclusive, true), s.as(3)) == lock_status::waiting);
    m.release_session(2);
    REQUIRE_FALSE(s.log.empty());
    CHECK(s.log.back() == std::make_pair(3, lock_status::granted));
    CHECK(m.list().size() == 1);
}

namespace
{

// The invariants of the table after any step: no two sessions hold conflicting modes, and no table or advisory
// waiter could have been granted (no wake-up was lost); a row waiter conflicts with a holder.
void check_invariants(const lock_manager& m)
{
    const auto all = m.list();
    std::map<std::tuple<int, uint32_t, std::string>, std::vector<lock_manager::held_lock>> by;
    for (const auto& l : all)
        by[{static_cast<int>(l.kind), l.tree, l.key}].push_back(l);
    for (const auto& [target, locks] : by)
    {
        std::vector<lock_manager::held_lock> held, waiting;
        for (const auto& l : locks)
            (l.granted ? held : waiting).push_back(l);
        for (size_t i = 0; i < held.size(); ++i)
            for (size_t j = i + 1; j < held.size(); ++j)
                if (held[i].owner != held[j].owner)
                    REQUIRE_FALSE(lock_conflicts(held[i].kind, held[i].mode, held[j].mode));
        for (size_t w = 0; w < waiting.size(); ++w)
        {
            const auto& x = waiting[w];
            bool blocked = false, holds_some = false;
            for (const auto& h : held)
            {
                if (h.owner == x.owner)
                    holds_some = true;
                else if (lock_conflicts(x.kind, x.mode, h.mode))
                    blocked = true;
            }
            if (!holds_some && x.kind != lock_kind::row)
                for (size_t a = 0; a < w; ++a)
                    if (waiting[a].owner != x.owner && lock_conflicts(x.kind, x.mode, waiting[a].mode))
                        blocked = true;
            INFO("a waiter of session " << x.owner << " that nothing holds back");
            REQUIRE(blocked);
        }
    }
}

}   // namespace

TEST_CASE("random requests, releases, timeouts and cancels keep the table consistent")
{
    for (uint32_t seed = 1; seed <= 300; ++seed)
    {
        std::mt19937 rng(seed);
        lock_manager m;
        uint64_t now = 0;
        const char* keys[] = {"a", "b", "c"};
        int granted = 0, ended = 0;
        for (int step = 0; step < 300; ++step)
        {
            const uint64_t owner = 1 + rng() % 5;
            const int what = static_cast<int>(rng() % 10);
            if (what < 6 && !m.waiting(owner))
            {
                lock_request r;
                r.owner = owner;
                r.kind = static_cast<lock_kind>(rng() % 3);
                r.tree = r.kind == lock_kind::advisory ? 1 : 7;
                r.key = r.kind == lock_kind::table ? std::string_view() : std::string_view(keys[rng() % 3]);
                r.mode = static_cast<uint8_t>(rng() % (r.kind == lock_kind::table ? 8 : r.kind == lock_kind::row ? 4 : 2));
                r.session = r.kind == lock_kind::advisory && rng() % 2;
                r.level = rng() % 3;
                r.wait = static_cast<lock_wait>(rng() % 3);
                r.deadline_ms = rng() % 2 ? now + 1 + rng() % 50 : 0;
                // A table lock as txn::lock_table takes it: the fast path first, half of the time.
                if (r.kind == lock_kind::table && rng() % 2 && m.acquire_fast(r.owner, r.tree, r.mode, r.level))
                    ++granted;
                else
                {
                    const lock_status st =
                        m.acquire(r, [&](lock_status s) { s == lock_status::granted ? ++granted : ++ended; });
                    if (st == lock_status::granted)
                        ++granted;
                }
            }
            else if (what == 6)
                m.release_transaction(owner);
            else if (what == 7)
                m.release_from_level(owner, rng() % 3);
            else if (what == 8)
            {
                now += rng() % 30;
                m.expire(now);
            }
            else if (rng() % 2)
                m.cancel(owner);
            else
                m.relevel(owner, 1 + rng() % 2, rng() % 2);
            check_invariants(m);
        }
        for (uint64_t o = 1; o <= 5; ++o)
            m.release_session(o);
        CHECK(m.targets() == 0);
        CHECK(m.waiters() == 0);
        CHECK(m.list().empty());
        CHECK(granted > 0);
    }
}
