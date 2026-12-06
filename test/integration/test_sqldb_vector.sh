#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# pgvector 0.8.7's types and its hnsw index (plan sqldb_P61 P3 "vector mit HNSW"): values, distances and refusals,
# CREATE INDEX ... USING hnsw's checks, ORDER BY distance LIMIT read from the graph, the graph following inserts,
# updates, deletes and rollbacks, a REPEATABLE READ snapshot that still sees a deleted row, a restart, the catalog's
# rows and the recall of the graph.  Each value and SQLSTATE is what pgvector 0.8.7 on Postgres 18.7 gives.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a distance, aggregate or text form off by a rounding, a refusal under the wrong SQLSTATE
#   * an option, class or column hnsw takes where pgvector refuses it, in another order of checks
#   * the planner reading the whole table where the index serves, or the index where it cannot (DESC)
#   * a graph that misses a row committed after it was built, returns one deleted or rolled back, or keeps an
#     updated row at its old place
#   * a snapshot losing a row deleted after it began, as a graph that drops dead nodes at once would
#   * a graph not rebuilt after a restart, the catalog without hnsw, ivfflat or their classes
#   * a graph whose links are so poor that the nearest ten are mostly missed
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_vector
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2395))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'exec 7>&- 2>/dev/null; daemon_stop' EXIT

echo "=== Integration: pgvector's types and hnsw ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
CONN="host=127.0.0.1 port=$P user=postgres dbname=postgres"
# Statements of one session, their rows on one line, an error as its message; qs: the SQLSTATE alone.
q() { timeout 60 "$PSQL" -XAtq -v VERBOSITY=default "$CONN" -c "$1" 2>&1 |
      sed 's/^ERROR:  /ERROR: /' | grep -v '^HINT\|^LINE\|^ *^\|^CONTEXT\|^DETAIL' | tr '\n' ' ' | sed 's/ $//'; }
qs() { timeout 60 "$PSQL" -XAtq -v VERBOSITY=verbose "$CONN" -c "$1" 2>&1 |
       sed -n 's/^ERROR:  \([0-9A-Z]\{5\}\):.*/\1/p' | head -1; }
# A session that stays open: its statements through a pipe, each answer up to its marker.
rm -f "$T/a.in"; mkfifo "$T/a.in"
timeout 300 "$PSQL" -XAtq "$CONN" < "$T/a.in" > "$T/a.out" 2>&1 &
exec 7> "$T/a.in"
qa() { local n; n=$(( $(grep -c '^@@' "$T/a.out") + 1 )); local off; off=$(stat -c %s "$T/a.out")
       printf '%s\n\\echo @@%s\n' "$1" "$n" >&7
       for _ in $(seq 1 200); do grep -q "^@@$n\$" "$T/a.out" && break; sleep 0.05; done
       tail -c +$((off+1)) "$T/a.out" | grep -v '^@@' | tr '\n' ' ' | sed 's/ *$//'; }

q "CREATE EXTENSION vector" >/dev/null
ok "$(q "SELECT '[1,2,3]'::vector, '[1.5,-2]'::halfvec, '{1:1.5,3:2}/5'::sparsevec, '[1,2,3]'::vector(3)")" "[1,2,3]|[1.5,-2]|{1:1.5,3:2}/5|[1,2,3]" \
   "vector, halfvec and sparsevec in and out, a typmod held"
ok "$(q "SELECT '[1,2,3]'::vector <-> '[4,5,6]', '[1,2,3]'::vector <#> '[4,5,6]', '[1,2,3]'::vector <=> '[4,5,6]', '[1,2,3]'::vector <+> '[4,5,6]'")" "5.196152422706632|-32|0.025368153802923787|9" \
   "<->, <#>, <=> and <+> of two vectors"
ok "$(q "SELECT avg(v), sum(v) FROM (VALUES ('[1,2]'::vector),('[3,5]')) t(v)")" "[2,3.5]|[4,7]" \
   "avg and sum of vectors"
ok "$(qs "SELECT '[1,2]'::vector(3)")" "22000" \
   "a value of other dimensions than its column's: 22000"
ok "$(qs "SELECT '[1,nan]'::vector")" "22000" \
   "NaN refused: 22000"
ok "$(qs "SELECT '[1,2,3]'::vector <-> '[4,5]'")" "22000" \
   "distance between different dimensions: 22000"
q "CREATE TABLE items (id int PRIMARY KEY, v vector(3), h halfvec(3), s sparsevec(5), b bit(4), u vector); INSERT INTO items SELECT g, ARRAY[sin(g), cos(g), sin(2*g)]::vector, ARRAY[sin(g), cos(g), sin(2*g)]::halfvec, ('{1:' || g || ',3:' || (g % 5 + 1) || '}/5')::sparsevec, (g % 16)::bit(4), ARRAY[g, 1]::vector FROM generate_series(1, 300) g" >/dev/null
ok "$(qs "CREATE INDEX ON items USING hnsw (v)")" "42704" \
   "hnsw has no default operator class: 42704"
ok "$(qs "CREATE INDEX ON items USING hnsw (v vector_l2_ops) WITH (m = 1)")" "22023" \
   "m below 2: 22023"
ok "$(qs "CREATE INDEX ON items USING hnsw (v vector_l2_ops) WITH (m = 16, ef_construction = 20)")" "22023" \
   "ef_construction below 2 * m: 22023"
ok "$(qs "CREATE UNIQUE INDEX ON items USING hnsw (v vector_l2_ops)")" "0A000" \
   "a unique hnsw index: 0A000"
ok "$(qs "CREATE INDEX ON items USING hnsw (v vector_l2_ops, h halfvec_l2_ops)")" "0A000" \
   "a multicolumn hnsw index: 0A000"
ok "$(qs "CREATE INDEX ON items USING hnsw (u vector_l2_ops)")" "22023" \
   "a column without dimensions: 22023"
ok "$(qs "CREATE INDEX ON items USING hnsw (v halfvec_l2_ops)")" "42804" \
   "a class of another type: 42804"
ok "$(qs "CREATE TEMP TABLE wide (v vector(2001)); CREATE INDEX ON wide USING hnsw (v vector_l2_ops)")" "54000" \
   "more than 2000 dimensions: 54000"
q "CREATE INDEX iv ON items USING hnsw (v vector_l2_ops) WITH (m = 4, ef_construction = 16); CREATE INDEX ih ON items USING hnsw (h halfvec_cosine_ops); CREATE INDEX isp ON items USING hnsw (s sparsevec_l1_ops); CREATE INDEX ib ON items USING hnsw (b bit_hamming_ops); CREATE INDEX iip ON items USING hnsw (v vector_ip_ops)" >/dev/null
ok "$(q "SELECT pg_get_indexdef('iv'::regclass), pg_get_indexdef('ih'::regclass)")" "CREATE INDEX iv ON public.items USING hnsw (v vector_l2_ops) WITH (m='4', ef_construction='16')|CREATE INDEX ih ON public.items USING hnsw (h halfvec_cosine_ops)" \
   "pg_get_indexdef names the method, the class and the options"
ok "$(q "SET enable_seqscan = off; EXPLAIN (COSTS OFF) SELECT id FROM items ORDER BY v <-> '[0.3,0.1,0.2]' LIMIT 5")" "Limit   ->  Index Scan using iv on items         Order By: (v <-> '[0.3,0.1,0.2]'::vector)" \
   "EXPLAIN: an Index Scan ordered by the distance"
ok "$(q "SET enable_seqscan = off; SELECT id FROM items ORDER BY v <-> '[0.3,0.1,0.2]' LIMIT 5")" "58 102 14 146 190" \
   "the 5 nearest by L2"
# pgvector answers in the order of its normalized halves (120 164 76 ...); here the rows are ranked again by
# the exact distance, 76 (0.020233) before 164 (0.020418).
ok "$(q "SET enable_seqscan = off; SELECT id FROM items ORDER BY h <=> '[0.1,0.2,0.3]' LIMIT 5")" "120 76 164 32 208" \
   "the 5 nearest by halfvec cosine"
ok "$(q "SET enable_seqscan = off; SELECT id FROM items ORDER BY v <#> '[1,1,1]' LIMIT 3")" "183 139 227" \
   "the 3 nearest by inner product"
ok "$(q "SET enable_seqscan = off; SELECT id FROM items WHERE id % 2 = 0 ORDER BY v <-> '[0.3,0.1,0.2]' LIMIT 5")" "58 102 14 146 190" \
   "a filter beside the index's order"
ok "$(q "SET enable_seqscan = off; EXPLAIN (COSTS OFF) SELECT id FROM items ORDER BY v <-> '[0.3,0.1,0.2]' DESC LIMIT 2")" "Limit   ->  Sort         Sort Key: ((v <-> '[0.3,0.1,0.2]'::vector)) DESC         ->  Seq Scan on items               Disabled: true" \
   "DESC is no index order: a Sort, the Seq Scan Disabled"
ok "$(q "SELECT id FROM items ORDER BY v <-> '[0.3,0.1,0.2]' LIMIT 5")" "58 102 14 146 190" \
   "without enable_seqscan off and with LIMIT the index serves too"
ok "$(qs "SELECT NULL::vector IS NULL; SET hnsw.ef_search = 0")" "22023" \
   "hnsw.ef_search 0: 22023"
ok "$(q "SET hnsw.ef_search = 10; SHOW hnsw.ef_search")" "10" \
   "hnsw.ef_search set and shown"
ok "$(qs "SELECT NULL::vector IS NULL; SET hnsw.iterative_scan = bogus")" "22023" \
   "hnsw.iterative_scan of an unknown value: 22023"
ok "$(qs "CREATE TEMP TABLE sp (s sparsevec(2000)); CREATE INDEX ON sp USING hnsw (s sparsevec_l2_ops); INSERT INTO sp VALUES (('{' || (SELECT string_agg(g || ':1', ',') FROM generate_series(1, 1001) g) || '}/2000')::sparsevec)")" "54000" \
   "a sparsevec of more than 1000 non-zero elements into an hnsw index: 54000"
# Each change commits on its own before the read, so the graph has to take it from the commit (not as the reader's own row).
q "INSERT INTO items VALUES (1000, '[0.3,0.1,0.2]', '[0.3,0.1,0.2]', '{1:1}/5', '1010', '[1,1]')" >/dev/null
ok "$(q "SET enable_seqscan = off; SELECT id FROM items ORDER BY v <-> '[0.3,0.1,0.2]' LIMIT 1")" "1000" \
   "an inserted row is found"
q "UPDATE items SET v = '[100,100,100]' WHERE id = 1000" >/dev/null
ok "$(q "SET enable_seqscan = off; SELECT id FROM items ORDER BY v <-> '[0.3,0.1,0.2]' LIMIT 1; SELECT id FROM items ORDER BY v <-> '[100,100,100]' LIMIT 1")" "58 1000" \
   "an updated row is found at its new place, not at its old one"
q "DELETE FROM items WHERE id = 1000" >/dev/null
ok "$(q "SET enable_seqscan = off; SELECT count(*) FROM (SELECT id FROM items ORDER BY v <-> '[100,100,100]' LIMIT 5) n WHERE id = 1000")" "0" \
   "a deleted row is not found"
ok "$(q "BEGIN; INSERT INTO items (id, v) VALUES (1001, '[0.3,0.1,0.2]'); ROLLBACK; SET enable_seqscan = off; SELECT id FROM items ORDER BY v <-> '[0.3,0.1,0.2]' LIMIT 1")" "58" \
   "a rolled back insert is not found"
ok "$(q "SELECT amname FROM pg_am WHERE amname IN ('hnsw', 'ivfflat') ORDER BY 1")" "hnsw ivfflat" \
   "pg_am has hnsw and ivfflat"
ok "$(q "SELECT a.amname, count(*), count(*) FILTER (WHERE c.opcdefault) FROM pg_opclass c JOIN pg_am a ON a.oid = c.opcmethod WHERE a.amname IN ('hnsw', 'ivfflat') GROUP BY 1 ORDER BY 1")" "hnsw|14|0 ivfflat|7|1" \
   "pg_opclass: 14 classes of hnsw, 7 of ivfflat, one default"
ok "$(q "SELECT opcname FROM pg_opclass c JOIN pg_am a ON a.oid = c.opcmethod WHERE a.amname = 'ivfflat' AND opcdefault")" "vector_l2_ops" \
   "ivfflat's default class"
ok "$(q "SELECT a.amname FROM pg_class i JOIN pg_am a ON a.oid = i.relam WHERE i.relname = 'iv'")" "hnsw" \
   "pg_class.relam of an hnsw index"

# ── a snapshot keeps a row deleted after it began; a restart rebuilds the graph ─────────────────────────────────────
NEAR="SET enable_seqscan = off; SELECT id FROM items ORDER BY v <-> '[0.3,0.1,0.2]' LIMIT 1"
qa "BEGIN ISOLATION LEVEL REPEATABLE READ;" >/dev/null
r="$(qa "$NEAR;")"
q "DELETE FROM items WHERE id = 58" >/dev/null
r="$r $(qa "$NEAR;")"
qa "COMMIT;" >/dev/null
ok "$r $(q "$NEAR")" "58 58 102" "a REPEATABLE READ snapshot still finds a row deleted after it began, a new one does not"
q "BEGIN; CREATE INDEX itx ON items USING hnsw (v vector_cosine_ops); SET LOCAL enable_seqscan = off; SELECT id FROM items ORDER BY v <=> '[0.3,0.1,0.2]' LIMIT 1; ROLLBACK" >/dev/null
ok "$(q "SELECT count(*) FROM pg_class WHERE relname = 'itx'")" "0" "an index made and read in a transaction that rolls back is gone"
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" || { echo "  FAIL: the runtime does not answer after its restart"; exit 1; }
ok "$(q "$NEAR") $(q "SET enable_seqscan = off; EXPLAIN (COSTS OFF) ${NEAR#*; }" | grep -c 'Index Scan using iv')" "102 1" \
   "after a restart the graph is built again from the index's tree"

# ── recall: the graph's ten nearest against the exact ten, 20 queries over 2000 points in 8 dimensions ─────────────
q "SELECT setseed(0.5); CREATE TABLE pts AS SELECT g AS id, (SELECT array_agg(random())::real[] FROM generate_series(1, 8) WHERE g > 0)::vector(8) AS v FROM generate_series(1, 2000) g; CREATE INDEX ON pts USING hnsw (v vector_l2_ops)" >/dev/null
hit=0
for i in $(seq 1 20); do
    v=$(q "SELECT v FROM pts WHERE id = $((i * 97))")
    a=$(q "SET enable_seqscan = off; SELECT id FROM pts ORDER BY v <-> '$v' LIMIT 10" | tr ' ' '\n' | sort)
    e=$(q "SET enable_indexscan = off; SELECT id FROM pts ORDER BY v <-> '$v' LIMIT 10" | tr ' ' '\n' | sort)
    hit=$((hit + $(comm -12 <(echo "$a") <(echo "$e") | grep -c .)))
done
ok "$([ "$hit" -ge 190 ] && echo good || echo "$hit/200")" "good" "recall@10 of the graph at least 0.95"

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -gt 0 ]
