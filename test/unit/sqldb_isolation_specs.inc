// Isolation cases: steps of two or three sessions on a table t (k int primary key, v int), and the transcript
// Postgres 18.7 gave for them (expect).  A step that does not end within the round is "<waiting>"; it is reported
// "<done>" in the round it ended.  The expect parts come from ~/socketley-perf/sql/h2/iso/run_pg.py, which runs the
// specs against a Postgres and writes them in; edit a spec, then run it again.  `pg:` steps run on Postgres only.

struct iso_case
{
    const char* name;
    const char* spec;
    const char* expect;
};

static const iso_case iso_cases[] = {
    {"rc-update-waits-then-reads-the-newer-row", R"SPEC(
setup: 1=10 2=20
s1: BEGIN
s2: BEGIN
s1: UPDATE t SET v = v + 1 WHERE k = 1
s2: UPDATE t SET v = v + 10 WHERE k = 1
s1: COMMIT
s2: SELECT v FROM t WHERE k = 1
s2: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s2: BEGIN -> BEGIN
s1: UPDATE t SET v = v + 1 WHERE k = 1 -> UPDATE 1
s2: UPDATE t SET v = v + 10 WHERE k = 1 -> <waiting>
s1: COMMIT -> COMMIT
s2: <done> -> UPDATE 1
s2: SELECT v FROM t WHERE k = 1 -> 21
s2: COMMIT -> COMMIT
final: 1|21,2|20
)EXPECT"},

    {"rc-update-rechecks-its-where-on-the-newer-row", R"SPEC(
setup: 1=10 2=10
s1: BEGIN
s1: UPDATE t SET v = 11 WHERE k = 1
s2: UPDATE t SET v = 99 WHERE v = 10
s1: COMMIT
s2: SELECT k, v FROM t ORDER BY k
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: UPDATE t SET v = 11 WHERE k = 1 -> UPDATE 1
s2: UPDATE t SET v = 99 WHERE v = 10 -> <waiting>
s1: COMMIT -> COMMIT
s2: <done> -> UPDATE 1
s2: SELECT k, v FROM t ORDER BY k -> 1|11,2|99
final: 1|11,2|99
)EXPECT"},

    {"rc-update-of-a-row-deleted-meanwhile-updates-nothing", R"SPEC(
setup: 1=10
s1: BEGIN
s1: DELETE FROM t WHERE k = 1
s2: UPDATE t SET v = 5 WHERE k = 1
s1: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: DELETE FROM t WHERE k = 1 -> DELETE 1
s2: UPDATE t SET v = 5 WHERE k = 1 -> <waiting>
s1: COMMIT -> COMMIT
s2: <done> -> UPDATE 0
final: (none)
)EXPECT"},

    {"rc-each-statement-sees-what-committed-before-it", R"SPEC(
setup: 1=10
s1: BEGIN
s1: SELECT v FROM t WHERE k = 1
s2: UPDATE t SET v = 11 WHERE k = 1
s1: SELECT v FROM t WHERE k = 1
s2: INSERT INTO t VALUES (2, 20)
s1: SELECT sum(v) FROM t
s1: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: SELECT v FROM t WHERE k = 1 -> 10
s2: UPDATE t SET v = 11 WHERE k = 1 -> UPDATE 1
s1: SELECT v FROM t WHERE k = 1 -> 11
s2: INSERT INTO t VALUES (2, 20) -> INSERT 0 1
s1: SELECT sum(v) FROM t -> 31
s1: COMMIT -> COMMIT
final: 1|11,2|20
)EXPECT"},

    {"rr-keeps-its-snapshot", R"SPEC(
setup: 1=10
s1: BEGIN ISOLATION LEVEL REPEATABLE READ
s1: SELECT sum(v) FROM t
s2: UPDATE t SET v = 11 WHERE k = 1
s2: INSERT INTO t VALUES (2, 20)
s1: SELECT sum(v) FROM t
s1: COMMIT
s1: SELECT sum(v) FROM t
)SPEC", R"EXPECT(
s1: BEGIN ISOLATION LEVEL REPEATABLE READ -> BEGIN
s1: SELECT sum(v) FROM t -> 10
s2: UPDATE t SET v = 11 WHERE k = 1 -> UPDATE 1
s2: INSERT INTO t VALUES (2, 20) -> INSERT 0 1
s1: SELECT sum(v) FROM t -> 10
s1: COMMIT -> COMMIT
s1: SELECT sum(v) FROM t -> 31
final: 1|11,2|20
)EXPECT"},

    {"rr-update-of-a-row-changed-since-its-snapshot", R"SPEC(
setup: 1=10
s1: BEGIN ISOLATION LEVEL REPEATABLE READ
s1: SELECT v FROM t WHERE k = 1
s2: UPDATE t SET v = 11 WHERE k = 1
s1: UPDATE t SET v = v + 1 WHERE k = 1
s1: SELECT v FROM t WHERE k = 1
s1: ROLLBACK
)SPEC", R"EXPECT(
s1: BEGIN ISOLATION LEVEL REPEATABLE READ -> BEGIN
s1: SELECT v FROM t WHERE k = 1 -> 10
s2: UPDATE t SET v = 11 WHERE k = 1 -> UPDATE 1
s1: UPDATE t SET v = v + 1 WHERE k = 1 -> ERROR 40001
s1: SELECT v FROM t WHERE k = 1 -> ERROR 25P02
s1: ROLLBACK -> ROLLBACK
final: 1|11
)EXPECT"},

    {"rr-waits-for-the-writer-then-fails-when-it-commits", R"SPEC(
setup: 1=10
s1: BEGIN ISOLATION LEVEL REPEATABLE READ
s1: SELECT v FROM t WHERE k = 1
s2: BEGIN
s2: UPDATE t SET v = 11 WHERE k = 1
s1: UPDATE t SET v = v + 1 WHERE k = 1
s2: COMMIT
s1: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN ISOLATION LEVEL REPEATABLE READ -> BEGIN
s1: SELECT v FROM t WHERE k = 1 -> 10
s2: BEGIN -> BEGIN
s2: UPDATE t SET v = 11 WHERE k = 1 -> UPDATE 1
s1: UPDATE t SET v = v + 1 WHERE k = 1 -> <waiting>
s2: COMMIT -> COMMIT
s1: <done> -> ERROR 40001
s1: COMMIT -> ROLLBACK
final: 1|11
)EXPECT"},

    {"rr-waits-for-the-writer-then-goes-when-it-rolls-back", R"SPEC(
setup: 1=10
s1: BEGIN ISOLATION LEVEL REPEATABLE READ
s1: SELECT v FROM t WHERE k = 1
s2: BEGIN
s2: UPDATE t SET v = 11 WHERE k = 1
s1: UPDATE t SET v = v + 1 WHERE k = 1
s2: ROLLBACK
s1: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN ISOLATION LEVEL REPEATABLE READ -> BEGIN
s1: SELECT v FROM t WHERE k = 1 -> 10
s2: BEGIN -> BEGIN
s2: UPDATE t SET v = 11 WHERE k = 1 -> UPDATE 1
s1: UPDATE t SET v = v + 1 WHERE k = 1 -> <waiting>
s2: ROLLBACK -> ROLLBACK
s1: <done> -> UPDATE 1
s1: COMMIT -> COMMIT
final: 1|11
)EXPECT"},

    {"rr-deleted-meanwhile", R"SPEC(
setup: 1=10
s1: BEGIN ISOLATION LEVEL REPEATABLE READ
s1: SELECT v FROM t WHERE k = 1
s2: DELETE FROM t WHERE k = 1
s1: DELETE FROM t WHERE k = 1
s1: ROLLBACK
)SPEC", R"EXPECT(
s1: BEGIN ISOLATION LEVEL REPEATABLE READ -> BEGIN
s1: SELECT v FROM t WHERE k = 1 -> 10
s2: DELETE FROM t WHERE k = 1 -> DELETE 1
s1: DELETE FROM t WHERE k = 1 -> ERROR 40001
s1: ROLLBACK -> ROLLBACK
final: (none)
)EXPECT"},

    {"rr-write-skew-is-not-prevented", R"SPEC(
setup: 1=10 2=10
s1: BEGIN ISOLATION LEVEL REPEATABLE READ
s2: BEGIN ISOLATION LEVEL REPEATABLE READ
s1: SELECT sum(v) FROM t
s2: SELECT sum(v) FROM t
s1: UPDATE t SET v = 0 WHERE k = 1
s2: UPDATE t SET v = 0 WHERE k = 2
s1: COMMIT
s2: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN ISOLATION LEVEL REPEATABLE READ -> BEGIN
s2: BEGIN ISOLATION LEVEL REPEATABLE READ -> BEGIN
s1: SELECT sum(v) FROM t -> 20
s2: SELECT sum(v) FROM t -> 20
s1: UPDATE t SET v = 0 WHERE k = 1 -> UPDATE 1
s2: UPDATE t SET v = 0 WHERE k = 2 -> UPDATE 1
s1: COMMIT -> COMMIT
s2: COMMIT -> COMMIT
final: 1|0,2|0
)EXPECT"},

    {"deadlock-of-two", R"SPEC(
setup: 1=10 2=20
pg: s1: SET deadlock_timeout = '10s'
pg: s2: SET deadlock_timeout = '100ms'
s1: BEGIN
s2: BEGIN
s1: UPDATE t SET v = 1 WHERE k = 1
s2: UPDATE t SET v = 2 WHERE k = 2
s1: UPDATE t SET v = 1 WHERE k = 2
s2: UPDATE t SET v = 2 WHERE k = 1
s1: COMMIT
s2: ROLLBACK
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s2: BEGIN -> BEGIN
s1: UPDATE t SET v = 1 WHERE k = 1 -> UPDATE 1
s2: UPDATE t SET v = 2 WHERE k = 2 -> UPDATE 1
s1: UPDATE t SET v = 1 WHERE k = 2 -> <waiting>
s2: UPDATE t SET v = 2 WHERE k = 1 -> ERROR 40P01
s1: <done> -> UPDATE 1
s1: COMMIT -> COMMIT
s2: ROLLBACK -> ROLLBACK
final: 1|1,2|1
)EXPECT"},

    {"deadlock-of-three", R"SPEC(
setup: 1=10 2=20 3=30
pg: s1: SET deadlock_timeout = '10s'
pg: s2: SET deadlock_timeout = '10s'
pg: s3: SET deadlock_timeout = '100ms'
s1: BEGIN
s2: BEGIN
s3: BEGIN
s1: SELECT v FROM t WHERE k = 1 FOR UPDATE
s2: SELECT v FROM t WHERE k = 2 FOR UPDATE
s3: SELECT v FROM t WHERE k = 3 FOR UPDATE
s1: SELECT v FROM t WHERE k = 2 FOR UPDATE
s2: SELECT v FROM t WHERE k = 3 FOR UPDATE
s3: SELECT v FROM t WHERE k = 1 FOR UPDATE
s3: ROLLBACK
s2: COMMIT
s1: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s2: BEGIN -> BEGIN
s3: BEGIN -> BEGIN
s1: SELECT v FROM t WHERE k = 1 FOR UPDATE -> 10
s2: SELECT v FROM t WHERE k = 2 FOR UPDATE -> 20
s3: SELECT v FROM t WHERE k = 3 FOR UPDATE -> 30
s1: SELECT v FROM t WHERE k = 2 FOR UPDATE -> <waiting>
s2: SELECT v FROM t WHERE k = 3 FOR UPDATE -> <waiting>
s3: SELECT v FROM t WHERE k = 1 FOR UPDATE -> ERROR 40P01
s2: <done> -> 30
s3: ROLLBACK -> ROLLBACK
s2: COMMIT -> COMMIT
s1: <done> -> 20
s1: COMMIT -> COMMIT
final: 1|10,2|20,3|30
)EXPECT"},

    {"lock-timeout", R"SPEC(
setup: 1=10
s2: SET lock_timeout = 100
s1: BEGIN
s1: SELECT v FROM t WHERE k = 1 FOR UPDATE
s2: UPDATE t SET v = 2 WHERE k = 1
s1: COMMIT
s2: UPDATE t SET v = 2 WHERE k = 1
)SPEC", R"EXPECT(
s2: SET lock_timeout = 100 -> SET
s1: BEGIN -> BEGIN
s1: SELECT v FROM t WHERE k = 1 FOR UPDATE -> 10
s2: UPDATE t SET v = 2 WHERE k = 1 -> ERROR 55P03
s1: COMMIT -> COMMIT
s2: UPDATE t SET v = 2 WHERE k = 1 -> UPDATE 1
final: 1|2
)EXPECT"},

    {"nowait-and-skip-locked", R"SPEC(
setup: 1=10 2=20 3=30
s1: BEGIN
s1: SELECT v FROM t WHERE k = 2 FOR UPDATE
s2: BEGIN
s2: SELECT v FROM t WHERE k = 2 FOR UPDATE NOWAIT
s2: ROLLBACK
s2: BEGIN
s2: SELECT k, v FROM t ORDER BY k FOR UPDATE SKIP LOCKED
s3: SELECT k, v FROM t ORDER BY k FOR UPDATE SKIP LOCKED
s2: COMMIT
s1: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: SELECT v FROM t WHERE k = 2 FOR UPDATE -> 20
s2: BEGIN -> BEGIN
s2: SELECT v FROM t WHERE k = 2 FOR UPDATE NOWAIT -> ERROR 55P03
s2: ROLLBACK -> ROLLBACK
s2: BEGIN -> BEGIN
s2: SELECT k, v FROM t ORDER BY k FOR UPDATE SKIP LOCKED -> 1|10,3|30
s3: SELECT k, v FROM t ORDER BY k FOR UPDATE SKIP LOCKED -> (none)
s2: COMMIT -> COMMIT
s1: COMMIT -> COMMIT
final: 1|10,2|20,3|30
)EXPECT"},

    {"row-lock-modes", R"SPEC(
setup: 1=10
s1: BEGIN
s1: UPDATE t SET v = 11 WHERE k = 1
s2: BEGIN
s2: SELECT v FROM t WHERE k = 1 FOR KEY SHARE
s2: SELECT v FROM t WHERE k = 1 FOR SHARE NOWAIT
s2: ROLLBACK
s3: BEGIN
s3: SELECT v FROM t WHERE k = 1 FOR SHARE
s1: COMMIT
s3: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: UPDATE t SET v = 11 WHERE k = 1 -> UPDATE 1
s2: BEGIN -> BEGIN
s2: SELECT v FROM t WHERE k = 1 FOR KEY SHARE -> 10
s2: SELECT v FROM t WHERE k = 1 FOR SHARE NOWAIT -> ERROR 55P03
s2: ROLLBACK -> ROLLBACK
s3: BEGIN -> BEGIN
s3: SELECT v FROM t WHERE k = 1 FOR SHARE -> <waiting>
s1: COMMIT -> COMMIT
s3: <done> -> 11
s3: COMMIT -> COMMIT
final: 1|11
)EXPECT"},

    {"shared-row-locks-share", R"SPEC(
setup: 1=10
s1: BEGIN
s1: SELECT v FROM t WHERE k = 1 FOR SHARE
s2: BEGIN
s2: SELECT v FROM t WHERE k = 1 FOR SHARE
s3: UPDATE t SET v = 5 WHERE k = 1
s1: COMMIT
s2: COMMIT
s3: SELECT v FROM t WHERE k = 1
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: SELECT v FROM t WHERE k = 1 FOR SHARE -> 10
s2: BEGIN -> BEGIN
s2: SELECT v FROM t WHERE k = 1 FOR SHARE -> 10
s3: UPDATE t SET v = 5 WHERE k = 1 -> <waiting>
s1: COMMIT -> COMMIT
s2: COMMIT -> COMMIT
s3: <done> -> UPDATE 1
s3: SELECT v FROM t WHERE k = 1 -> 5
final: 1|5
)EXPECT"},

    {"insert-of-the-same-key", R"SPEC(
setup: 1=10
s1: BEGIN
s1: INSERT INTO t VALUES (3, 30)
s2: INSERT INTO t VALUES (3, 31)
s1: COMMIT
s1: BEGIN
s1: INSERT INTO t VALUES (4, 40)
s2: INSERT INTO t VALUES (4, 41)
s1: ROLLBACK
s3: INSERT INTO t VALUES (1, 11)
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: INSERT INTO t VALUES (3, 30) -> INSERT 0 1
s2: INSERT INTO t VALUES (3, 31) -> <waiting>
s1: COMMIT -> COMMIT
s2: <done> -> ERROR 23505
s1: BEGIN -> BEGIN
s1: INSERT INTO t VALUES (4, 40) -> INSERT 0 1
s2: INSERT INTO t VALUES (4, 41) -> <waiting>
s1: ROLLBACK -> ROLLBACK
s2: <done> -> INSERT 0 1
s3: INSERT INTO t VALUES (1, 11) -> ERROR 23505
final: 1|10,3|30,4|41
)EXPECT"},

    {"rollback-to-savepoint-releases-its-locks", R"SPEC(
setup: 1=10 2=20
s1: BEGIN
s1: UPDATE t SET v = 21 WHERE k = 2
s1: SAVEPOINT a
s1: SELECT v FROM t WHERE k = 1 FOR UPDATE
s2: BEGIN
s2: SELECT v FROM t WHERE k = 1 FOR UPDATE NOWAIT
s2: ROLLBACK
s1: ROLLBACK TO a
s2: SELECT v FROM t WHERE k = 1 FOR UPDATE NOWAIT
s1: RELEASE a
s1: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: UPDATE t SET v = 21 WHERE k = 2 -> UPDATE 1
s1: SAVEPOINT a -> SAVEPOINT
s1: SELECT v FROM t WHERE k = 1 FOR UPDATE -> 10
s2: BEGIN -> BEGIN
s2: SELECT v FROM t WHERE k = 1 FOR UPDATE NOWAIT -> ERROR 55P03
s2: ROLLBACK -> ROLLBACK
s1: ROLLBACK TO a -> ROLLBACK
s2: SELECT v FROM t WHERE k = 1 FOR UPDATE NOWAIT -> 10
s1: RELEASE a -> RELEASE
s1: COMMIT -> COMMIT
final: 1|10,2|21
)EXPECT"},

    {"an-error-in-a-savepoint-releases-only-what-came-after-it", R"SPEC(
setup: 1=10 2=20
s1: BEGIN
s1: UPDATE t SET v = 21 WHERE k = 2
s1: SAVEPOINT a
s1: SELECT v FROM t WHERE k = 1 FOR UPDATE
s1: INSERT INTO t VALUES (2, 0)
s2: SELECT v FROM t WHERE k = 1 FOR UPDATE NOWAIT
s2: SELECT v FROM t WHERE k = 2 FOR UPDATE NOWAIT
s1: SELECT v FROM t WHERE k = 2
s1: ROLLBACK TO a
s1: SELECT v FROM t WHERE k = 2
s1: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: UPDATE t SET v = 21 WHERE k = 2 -> UPDATE 1
s1: SAVEPOINT a -> SAVEPOINT
s1: SELECT v FROM t WHERE k = 1 FOR UPDATE -> 10
s1: INSERT INTO t VALUES (2, 0) -> ERROR 23505
s2: SELECT v FROM t WHERE k = 1 FOR UPDATE NOWAIT -> 10
s2: SELECT v FROM t WHERE k = 2 FOR UPDATE NOWAIT -> ERROR 55P03
s1: SELECT v FROM t WHERE k = 2 -> ERROR 25P02
s1: ROLLBACK TO a -> ROLLBACK
s1: SELECT v FROM t WHERE k = 2 -> 21
s1: COMMIT -> COMMIT
final: 1|10,2|21
)EXPECT"},

    {"an-error-ends-the-transaction-and-its-locks-at-once", R"SPEC(
setup: 1=10 2=20
s1: BEGIN
s1: UPDATE t SET v = 11 WHERE k = 1
s1: INSERT INTO t VALUES (2, 0)
s2: SELECT v FROM t WHERE k = 1 FOR UPDATE NOWAIT
s1: SELECT v FROM t WHERE k = 1
s1: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: UPDATE t SET v = 11 WHERE k = 1 -> UPDATE 1
s1: INSERT INTO t VALUES (2, 0) -> ERROR 23505
s2: SELECT v FROM t WHERE k = 1 FOR UPDATE NOWAIT -> 10
s1: SELECT v FROM t WHERE k = 1 -> ERROR 25P02
s1: COMMIT -> ROLLBACK
final: 1|10,2|20
)EXPECT"},

    {"lock-table-access-exclusive", R"SPEC(
setup: 1=10
s1: BEGIN
s1: LOCK TABLE t IN ACCESS EXCLUSIVE MODE
s2: SELECT v FROM t WHERE k = 1
s1: UPDATE t SET v = 11 WHERE k = 1
s1: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: LOCK TABLE t IN ACCESS EXCLUSIVE MODE -> LOCK TABLE
s2: SELECT v FROM t WHERE k = 1 -> <waiting>
s1: UPDATE t SET v = 11 WHERE k = 1 -> UPDATE 1
s1: COMMIT -> COMMIT
s2: <done> -> 11
final: 1|11
)EXPECT"},

    {"lock-table-share-holds-off-writers-not-readers", R"SPEC(
setup: 1=10
s1: BEGIN
s1: LOCK TABLE t IN SHARE MODE
s2: SELECT v FROM t WHERE k = 1
s2: SELECT v FROM t WHERE k = 1 FOR UPDATE
s3: UPDATE t SET v = 2 WHERE k = 1
s1: COMMIT
s3: SELECT v FROM t WHERE k = 1
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: LOCK TABLE t IN SHARE MODE -> LOCK TABLE
s2: SELECT v FROM t WHERE k = 1 -> 10
s2: SELECT v FROM t WHERE k = 1 FOR UPDATE -> 10
s3: UPDATE t SET v = 2 WHERE k = 1 -> <waiting>
s1: COMMIT -> COMMIT
s3: <done> -> UPDATE 1
s3: SELECT v FROM t WHERE k = 1 -> 2
final: 1|2
)EXPECT"},

    {"lock-table-nowait-and-outside-a-block", R"SPEC(
setup: 1=10
s1: BEGIN
s1: SELECT v FROM t WHERE k = 1 FOR UPDATE
s2: BEGIN
s2: LOCK TABLE t IN EXCLUSIVE MODE NOWAIT
s2: ROLLBACK
s2: LOCK TABLE t IN ROW SHARE MODE
s1: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: SELECT v FROM t WHERE k = 1 FOR UPDATE -> 10
s2: BEGIN -> BEGIN
s2: LOCK TABLE t IN EXCLUSIVE MODE NOWAIT -> ERROR 55P03
s2: ROLLBACK -> ROLLBACK
s2: LOCK TABLE t IN ROW SHARE MODE -> ERROR 25P01
s1: COMMIT -> COMMIT
final: 1|10
)EXPECT"},

    {"a-reader-queues-behind-a-waiting-access-exclusive", R"SPEC(
setup: 1=10
s1: BEGIN
s1: SELECT v FROM t WHERE k = 1
s2: BEGIN
s2: LOCK TABLE t IN ACCESS EXCLUSIVE MODE
s3: SELECT v FROM t WHERE k = 1
s1: COMMIT
s2: UPDATE t SET v = 11 WHERE k = 1
s2: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: SELECT v FROM t WHERE k = 1 -> 10
s2: BEGIN -> BEGIN
s2: LOCK TABLE t IN ACCESS EXCLUSIVE MODE -> <waiting>
s3: SELECT v FROM t WHERE k = 1 -> <waiting>
s1: COMMIT -> COMMIT
s2: <done> -> LOCK TABLE
s2: UPDATE t SET v = 11 WHERE k = 1 -> UPDATE 1
s2: COMMIT -> COMMIT
s3: <done> -> 11
final: 1|11
)EXPECT"},

    {"a-row-share-lock-behind-a-waiting-updater", R"SPEC(
setup: 1=10
s1: BEGIN
s1: SELECT v FROM t WHERE k = 1 FOR SHARE
s2: UPDATE t SET v = 2 WHERE k = 1
s3: BEGIN
s3: SELECT v FROM t WHERE k = 1 FOR SHARE
s1: COMMIT
s3: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: SELECT v FROM t WHERE k = 1 FOR SHARE -> 10
s2: UPDATE t SET v = 2 WHERE k = 1 -> <waiting>
s3: BEGIN -> BEGIN
s3: SELECT v FROM t WHERE k = 1 FOR SHARE -> 10
s1: COMMIT -> COMMIT
s3: COMMIT -> COMMIT
s2: <done> -> UPDATE 1
final: 1|2
)EXPECT"},

    {"advisory-locks", R"SPEC(
setup: 1=10
s1: SELECT pg_advisory_lock(1)
s2: SELECT pg_try_advisory_lock(1)
s2: SELECT pg_advisory_lock(1)
s1: SELECT pg_advisory_unlock(1)
s1: SELECT pg_advisory_unlock(1)
s2: SELECT pg_advisory_unlock(1)
s1: BEGIN
s1: SELECT pg_advisory_xact_lock(5)
s2: SELECT pg_try_advisory_lock(5)
s1: COMMIT
s2: SELECT pg_try_advisory_lock(5)
s2: SELECT pg_advisory_unlock(5)
)SPEC", R"EXPECT(
s1: SELECT pg_advisory_lock(1) -> 
s2: SELECT pg_try_advisory_lock(1) -> f
s2: SELECT pg_advisory_lock(1) -> <waiting>
s1: SELECT pg_advisory_unlock(1) -> t
s2: <done> -> 
s1: SELECT pg_advisory_unlock(1) -> f
s2: SELECT pg_advisory_unlock(1) -> t
s1: BEGIN -> BEGIN
s1: SELECT pg_advisory_xact_lock(5) -> 
s2: SELECT pg_try_advisory_lock(5) -> f
s1: COMMIT -> COMMIT
s2: SELECT pg_try_advisory_lock(5) -> t
s2: SELECT pg_advisory_unlock(5) -> t
final: 1|10
)EXPECT"},

    {"rc-select-for-update-rechecks-its-where", R"SPEC(
setup: 1=10 2=10 3=10
s1: BEGIN
s1: UPDATE t SET v = 5 WHERE k = 1
s1: UPDATE t SET v = 15 WHERE k = 3
s2: SELECT k, v FROM t WHERE v > 8 ORDER BY k FOR UPDATE
s1: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s1: UPDATE t SET v = 5 WHERE k = 1 -> UPDATE 1
s1: UPDATE t SET v = 15 WHERE k = 3 -> UPDATE 1
s2: SELECT k, v FROM t WHERE v > 8 ORDER BY k FOR UPDATE -> <waiting>
s1: COMMIT -> COMMIT
s2: <done> -> 2|10,3|15
final: 1|5,2|10,3|15
)EXPECT"},

    {"lost-update-of-a-counter-is-prevented", R"SPEC(
setup: 1=0
s1: BEGIN
s2: BEGIN
s3: BEGIN
s1: UPDATE t SET v = v + 1 WHERE k = 1
s2: UPDATE t SET v = v + 1 WHERE k = 1
s3: UPDATE t SET v = v + 1 WHERE k = 1
s1: COMMIT
s2: COMMIT
s3: COMMIT
)SPEC", R"EXPECT(
s1: BEGIN -> BEGIN
s2: BEGIN -> BEGIN
s3: BEGIN -> BEGIN
s1: UPDATE t SET v = v + 1 WHERE k = 1 -> UPDATE 1
s2: UPDATE t SET v = v + 1 WHERE k = 1 -> <waiting>
s3: UPDATE t SET v = v + 1 WHERE k = 1 -> <waiting>
s1: COMMIT -> COMMIT
s2: <done> -> UPDATE 1
s2: COMMIT -> COMMIT
s3: <done> -> UPDATE 1
s3: COMMIT -> COMMIT
final: 1|3
)EXPECT"},
};
