#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# WITH RECURSIVE through psql as Postgres 18.7 answers it: a recursion read only as far as its reader reads, a
# recursive query inside another's recursive term computed again in every round, SEARCH and CYCLE with the columns
# they add, and the forms Postgres refuses with its messages and positions.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a CTE computed whole before its first row is read: an endless recursion under LIMIT never answers
#   * a CTE scan filling a batch before it hands rows on: the recursion runs rounds past the LIMIT (integer overflow)
#   * a CTE reader that pulls the subplan another reader has run to its end (a crash)
#   * a WITH query inside a recursive term kept from the first round, though it reads the outer worktable
#   * SEARCH BREADTH FIRST's depth read from the record of the round before ("could not identify column")
#   * the CYCLE mark not visible to the recursive term's WHERE, or * expanding the added columns there
#   * a self-reference in a non-recursive term, a subquery, an outer join or twice, an aggregate in the recursive
#     term, ORDER BY on the recursion, INTERSECT, mutual recursion: each answered as Postgres answers it
#   * the non-recursive term's type compared without its typmod, or against the right side's typmod
#   * a forward reference without Postgres' DETAIL and HINT, too many column names for a WITH query
#   * a WITH query not visible to ON CONFLICT DO UPDATE's subquery
#   * the target list bound after WHERE (the first error of a statement not the one Postgres reports)
#   * EXPLAIN without the CTE as an initplan under the root
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }

daemon_isolate sqldb_with
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1969))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: WITH RECURSIVE, SEARCH and CYCLE ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

q() { sql_psql "$P" postgres postgres postgres "$@" | tr '\n' ' ' | sed 's/ $//'; }
# The error's first line and, when given, its DETAIL and HINT; the caret's column from the LINE it points into.
err() { sql_psql "$P" postgres postgres postgres "$1" | grep -E '^(ERROR|DETAIL|HINT):' | tr '\n' ' ' | sed 's/ $//'; }
caret() { sql_psql "$P" postgres postgres postgres "$1" | awk '/^LINE /{p=length($1" "$2" ")} /^ *\^$/{print length($0)-p; exit}'; }

q "CREATE TABLE graph0 (f int, t int, label text)" \
  "INSERT INTO graph0 VALUES (1, 2, 'arc 1 -> 2'), (1, 3, 'arc 1 -> 3'), (2, 3, 'arc 2 -> 3'), (1, 4, 'arc 1 -> 4'), (4, 5, 'arc 4 -> 5')" \
  "CREATE TABLE z (k int PRIMARY KEY, v text)" "INSERT INTO z VALUES (1, 'a')" >/dev/null

# ── read as far as the reader reads ──────────────────────────────────────────
ok "$(q "WITH a(x) AS (VALUES (1), (2)) SELECT x, (SELECT max(x) FROM a) FROM a ORDER BY x")" "1|2 2|2" \
   "a WITH query read at its level and from a sublink: the second reader ends it while the first is between rows"
ok "$(q "WITH RECURSIVE t(n) AS (VALUES (1) UNION ALL SELECT n+1 FROM t) SELECT * FROM t LIMIT 10")" \
   "1 2 3 4 5 6 7 8 9 10" "an endless recursion under LIMIT 10 gives ten rows"
ok "$(q "WITH RECURSIVE q(n) AS (SELECT 1 UNION ALL (WITH RECURSIVE x(m, k) AS (SELECT n, 0 FROM q UNION ALL SELECT m+1, k+1 FROM x WHERE k < 2) SELECT m * 10 FROM x WHERE k = 2)) SELECT * FROM q LIMIT 4")" \
   "1 30 320 3220" "a recursion inside a recursive term runs again over each round, and stops with the LIMIT"
ok "$(q "WITH RECURSIVE t(n) AS (SELECT 1 UNION SELECT 10-n FROM t) SELECT * FROM t")" "1 9" \
   "UNION without ALL ends once a round brings nothing new"

# ── SEARCH and CYCLE ─────────────────────────────────────────────────────────
ok "$(q "WITH RECURSIVE g(f, t, label) AS (SELECT * FROM graph0 UNION ALL SELECT g0.* FROM graph0 g0, g WHERE g0.f = g.t) SEARCH BREADTH FIRST BY f, t SET seq SELECT f, t, seq FROM g ORDER BY seq")" \
   "1|2|(0,1,2) 1|3|(0,1,3) 1|4|(0,1,4) 2|3|(0,2,3) 4|5|(0,4,5) 2|3|(1,2,3) 4|5|(1,4,5)" \
   "SEARCH BREADTH FIRST orders by depth, then the columns"
ok "$(q "WITH RECURSIVE g(f, t, label) AS (SELECT * FROM graph0 UNION ALL SELECT g0.* FROM graph0 g0, g WHERE g0.f = g.t) SEARCH DEPTH FIRST BY f, t SET seq SELECT f, t FROM g ORDER BY seq")" \
   "1|2 2|3 1|3 1|4 4|5 2|3 4|5" "SEARCH DEPTH FIRST orders by the path"
ok "$(q "WITH RECURSIVE test AS (SELECT 0 AS x UNION ALL SELECT (x + 1) % 4 FROM test WHERE NOT is_cycle) CYCLE x SET is_cycle USING path SELECT x, is_cycle, path FROM test")" \
   "0|f|{(0)} 1|f|{(0),(1)} 2|f|{(0),(1),(2)} 3|f|{(0),(1),(2),(3)} 0|t|{(0),(1),(2),(3),(0)}" \
   "the recursive term reads the CYCLE mark by name"
ok "$(q "WITH RECURSIVE a AS (SELECT 1 AS b UNION ALL SELECT * FROM a) CYCLE b SET c USING p SELECT * FROM a")" \
   "1|f|{(1)} 1|t|{(1),(1)}" "* in the recursive term leaves out the columns CYCLE adds, * outside shows them"
ok "$(err "WITH RECURSIVE x(col) AS (SELECT 1 UNION (WITH x AS (SELECT * FROM x) SELECT * FROM x)) SEARCH DEPTH FIRST BY col SET seq SELECT * FROM x")" \
   'ERROR:  with a SEARCH or CYCLE clause, the recursive reference to WITH query "x" must be at the top level of its right-hand SELECT' \
   "a reference hidden by the term's own WITH is no reference at the top level"

# ── the forms Postgres refuses ───────────────────────────────────────────────
ok "$(err "WITH RECURSIVE x (id) AS (SELECT 1 UNION ALL SELECT id+1 FROM y WHERE id < 5), y (id) AS (SELECT 1 UNION ALL SELECT id+1 FROM x WHERE id < 5) SELECT * FROM x")" \
   "ERROR:  mutual recursion between WITH items is not implemented" "mutual recursion"
ok "$(err "WITH RECURSIVE x(n) AS (SELECT n FROM x UNION ALL SELECT 1) SELECT * FROM x")" \
   'ERROR:  recursive reference to query "x" must not appear within its non-recursive term' "a reference in the non-recursive term"
ok "$(caret "WITH RECURSIVE x(n) AS (SELECT n FROM x UNION ALL SELECT 1) SELECT * FROM x")" "39" \
   "... pointed at where it is read"
ok "$(err "WITH RECURSIVE x(n) AS (SELECT 1 UNION ALL SELECT x.n+1 FROM z LEFT JOIN x ON x.n = z.k WHERE n < 10) SELECT * FROM x")" \
   'ERROR:  recursive reference to query "x" must not appear within an outer join' "a reference on an outer join's nullable side"
ok "$(err "WITH RECURSIVE x(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM x WHERE n IN (SELECT * FROM x)) SELECT * FROM x")" \
   'ERROR:  recursive reference to query "x" must not appear within a subquery' "a reference in a subquery"
ok "$(err "WITH RECURSIVE foo(i) AS (values (1) UNION ALL (SELECT i+1 FROM foo WHERE i < 10 UNION ALL SELECT i+1 FROM foo WHERE i < 5)) SELECT * FROM foo")" \
   'ERROR:  recursive reference to query "foo" must not appear more than once' "two references"
ok "$(err "WITH RECURSIVE foo(i) AS (values (1) UNION ALL (SELECT i+1 FROM foo WHERE i < 10 EXCEPT SELECT i+1 FROM foo WHERE i < 5)) SELECT * FROM foo")" \
   'ERROR:  recursive reference to query "foo" must not appear within EXCEPT' "a reference below EXCEPT"
ok "$(err "WITH RECURSIVE x(n) AS (SELECT 1 UNION ALL SELECT count(*) FROM x) SELECT * FROM x")" \
   "ERROR:  aggregate functions are not allowed in a recursive query's recursive term" "an aggregate in the recursive term"
ok "$(err "WITH RECURSIVE x(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM x ORDER BY 1) SELECT * FROM x")" \
   "ERROR:  ORDER BY in a recursive query is not implemented" "ORDER BY on the recursion"
ok "$(err "WITH RECURSIVE x(n) AS (SELECT 1 INTERSECT SELECT n+1 FROM x) SELECT * FROM x")" \
   'ERROR:  recursive query "x" does not have the form non-recursive-term UNION [ALL] recursive-term' "INTERSECT as the recursion"
ok "$(err "WITH RECURSIVE x(n) AS (WITH sub AS (SELECT * FROM x) DELETE FROM z RETURNING k) SELECT * FROM x")" \
   'ERROR:  recursive query "x" must not contain data-modifying statements' "a change as the recursion"
ok "$(err "WITH RECURSIVE foo(i) AS (SELECT i::numeric(3,0) FROM (VALUES(1),(2)) t(i) UNION ALL SELECT (i+1)::numeric(10,0) FROM foo WHERE i < 10) SELECT * FROM foo")" \
   'ERROR:  recursive query "foo" column 1 has type numeric(3,0) in non-recursive term but type numeric overall HINT:  Cast the output of the non-recursive term to the correct type.' \
   "a typmod the sides do not share is the overall type's no more"
ok "$(err "WITH outermost(x) AS (SELECT 1 UNION (WITH innermost AS (SELECT 2) SELECT * FROM outermost UNION SELECT * FROM innermost)) SELECT * FROM outermost")" \
   'ERROR:  relation "outermost" does not exist DETAIL:  There is a WITH item named "outermost", but it cannot be referenced from this part of the query. HINT:  Use WITH RECURSIVE, or re-order the WITH items to remove forward references.' \
   "a reference forward without RECURSIVE"
ok "$(err "WITH x(n, b) AS (SELECT 1) SELECT * FROM x")" \
   'ERROR:  WITH query "x" has 1 columns available but 2 columns specified' "more column names than columns"

# ── WITH beside the rest of the statement ────────────────────────────────────
ok "$(q "WITH aa AS (SELECT 1 a, 'b' b) INSERT INTO z VALUES (1, 'x') ON CONFLICT (k) DO UPDATE SET v = (SELECT b FROM aa) RETURNING v")" \
   "b" "ON CONFLICT DO UPDATE's subquery reads the statement's WITH"
ok "$(err "SELECT n+1 FROM (SELECT '7'::text) t(n) WHERE n < 10")" \
   "ERROR:  operator does not exist: text + integer DETAIL:  No operator of that name accepts the given argument types. HINT:  You might need to add explicit type casts." \
   "the target list is bound before WHERE"
ok "$(sql_psql "$P" postgres postgres postgres "EXPLAIN (COSTS OFF) WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t) SELECT * FROM t LIMIT 10" | sed -n '1,3p;$p' | tr '\n' '/')" \
   "Limit/  CTE t/    ->  Recursive Union/  ->  CTE Scan on t/" "EXPLAIN shows the CTE as an initplan under the root"

echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
