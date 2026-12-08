#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# hnsw reads on every shard (sqldb_P61 item 5): the owner keeps an index's graph in a memfd, each other shard maps it
# and searches it on its own threads, without a move and without asking the owner; the owner's changes are published
# after the nodes they publish, the arrays map further as they grow, a graph of mostly dead nodes is built again beside
# the old one and replaces it, and a graph replaced (DROP/CREATE INDEX, a rebuild) is mapped again.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a mirror's view searched with its owner's dimensions unknown: every distance 0, the nearest rows wrong
#   * a mirror's read moving its session to the owner, or asking the owner per search, instead of its view
#   * a row the owner inserted or deleted missing from (or still in) a mirror's next search: the commit not
#     published to the views
#   * a view kept after DROP INDEX and CREATE INDEX: the mirror searching a graph no longer the index's
#   * a torn read under a writer returned as an answer: rows out of distance order or missing
#   * a mirror's search that has to begin again whenever the owner writes, so under a steady writer it gives up on its
#     view and asks the owner for nearly every search
#   * a graph that cannot grow past the arrays mapped at its start, or a view that reads past what it mapped
#   * a graph that only appends, so deletes and updates grow it without bound; a successor that loses commits made
#     while it was built, or that a mirror never maps
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }

daemon_isolate sql_vector_shards
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1993))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: hnsw reads on every shard ==="
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/^\(app:.*\)$/\1 admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql vs -p "$P" --shards 4 --bind 127.0.0.1 --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1
ok "$?" 0 "a runtime of four shards starts"
sql_ready "$P" >/dev/null 2>&1

stat_sum() { "$BIN" stats vs 2>/dev/null | awk -F: -v k="$1" '$1==k {s+=$2} END {print s+0}'; }

cat > "$T/drive.py" <<'PY'
import math, os, sys, threading, time, psycopg
port, phase = int(sys.argv[1]), sys.argv[2]
def say(name, value):
    print(f"{name}|{value}", flush=True)
def connect():
    return psycopg.connect(f"host=127.0.0.1 port={port} user=app password=app-pw dbname=postgres sslmode=disable "
                           f"connect_timeout=30", autocommit=True)
def vec(i):
    return [round(math.sin(i * 0.37), 4), round(math.cos(i * 0.11), 4), round(math.sin(i * 0.05 + 1), 4)]
def lit(v):
    return "[" + ",".join(str(x) for x in v) + "]"
def dist(a, b):
    return sum((x - y) ** 2 for x, y in zip(a, b))
# Connections until one lands on every shard: the shard is the top byte of the backend pid.
def spread():
    by = {}
    for _ in range(64):
        c = connect()
        s = c.execute("SELECT pg_backend_pid()").fetchone()[0] >> 24
        if s not in by:
            by[s] = c
            c.execute("SET hnsw.ef_search = 200")
        else:
            c.close()
        if len(by) == 4:
            break
    return by
QS = [[math.sin(k), math.cos(k * 2), math.sin(k * 3)] for k in range(20)]
SQL = "SELECT id, v::text FROM vt ORDER BY v <-> %s::vector(3) LIMIT 10"
def nearest(c, q):
    return [r[0] for r in c.execute(SQL, (lit(q),), prepare=True)]
def exact(rows, q):
    return [i for _, i in sorted((dist(v, q), i) for i, v in rows.items())[:10]]

if phase == "load":
    c = connect()
    c.execute("CREATE EXTENSION IF NOT EXISTS vector")
    c.execute("CREATE TABLE vt (id int PRIMARY KEY, v vector(3))")
    with c.cursor() as cur:
        with cur.copy("COPY vt (id, v) FROM STDIN") as cp:
            for i in range(1, 3001):
                cp.write_row((i, lit(vec(i))))
    c.execute("CREATE INDEX vt_v ON vt USING hnsw (v vector_l2_ops)")
    say("loaded", "ok")
elif phase == "read":
    rows = {i: vec(i) for i in range(1, 3001)}
    by = spread()
    say("shards", len(by))
    # Warm: each mirror asks for the graph once, then searches its view.
    for c in by.values():
        nearest(c, QS[0])
    time.sleep(1.5)
    wrong = 0
    for s, c in sorted(by.items()):
        for q in QS:
            if nearest(c, q) != exact(rows, q):
                wrong += 1
    say("wrong", wrong)
    say("moved", sum(1 for s, c in by.items() if c.execute("SELECT pg_backend_pid()").fetchone()[0] >> 24 != s))
elif phase == "write":
    rows = {i: vec(i) for i in range(1, 3001)}
    by = spread()
    w = connect()
    # A new row exactly at each probe and a deleted one: every mirror's next search sees both.
    for k, q in enumerate(QS[:5]):
        w.execute("INSERT INTO vt VALUES (%s, %s)", (5000 + k, lit(q)))
    w.execute("DELETE FROM vt WHERE id = ANY(%s)", (exact(rows, QS[5])[:3],))
    seen = 0
    for c in by.values():
        seen += sum(1 for k, q in enumerate(QS[:5]) if nearest(c, q)[0] == 5000 + k)
        seen += 0 if set(nearest(c, QS[5])) & set(exact(rows, QS[5])[:3]) else 1
    say("seen", seen)
elif phase == "reindex":
    by = spread()
    w = connect()
    w.execute("DROP INDEX vt_v")
    w.execute("CREATE INDEX vt_v2 ON vt USING hnsw (v vector_l2_ops) WITH (m = 8)")
    rows = {r[0]: [float(x) for x in r[1].strip("[]").split(",")] for r in w.execute("SELECT id, v::text FROM vt")}
    for c in by.values():
        nearest(c, QS[0])
    time.sleep(1.5)
    wrong = sum(1 for c in by.values() for q in QS if nearest(c, q) != exact(rows, q))
    say("wrong", wrong)
elif phase == "torn":
    by = spread()
    stop = time.time() + 4
    bad = [0, 0]
    def writer():
        w = connect()
        k = 0
        while time.time() < stop:
            w.execute("UPDATE vt SET v = %s WHERE id = %s", (lit(vec(k * 7 % 3000 + 1)[::-1]), k * 7 % 3000 + 1))
            k += 1
    def reader(c):
        n = 0
        while time.time() < stop:
            q = QS[n % len(QS)]
            got = c.execute(SQL, (lit(q),), prepare=True).fetchall()
            ds = [dist([float(x) for x in v.strip("[]").split(",")], q) for _, v in got]
            if len(got) != 10 or any(ds[i] > ds[i + 1] + 1e-5 for i in range(len(ds) - 1)):
                bad[0] += 1
            bad[1] += 1
            n += 1
    ts = [threading.Thread(target=writer)] + [threading.Thread(target=reader, args=(c,)) for c in by.values()]
    for t in ts: t.start()
    for t in ts: t.join()
    say("torn_bad", bad[0])
    say("torn_reads", "many" if bad[1] > 100 else bad[1])
elif phase == "grow":
    # 20000 rows past the graph's first windows while every shard searches; then a row exactly at each of five probes.
    by = spread()
    stop = [False]
    bad = [0, 0]
    def reader(c):
        n = 0
        while not stop[0]:
            q = QS[n % len(QS)]
            got = c.execute(SQL, (lit(q),), prepare=True).fetchall()
            ds = [dist([float(x) for x in v.strip("[]").split(",")], q) for _, v in got]
            if len(got) != 10 or any(ds[i] > ds[i + 1] + 1e-5 for i in range(len(ds) - 1)):
                bad[0] += 1
            bad[1] += 1
            n += 1
    ts = [threading.Thread(target=reader, args=(c,)) for c in by.values()]
    for t in ts: t.start()
    w = connect()
    with w.cursor() as cur:
        for b in range(10001, 30001, 1000):
            cur.executemany("INSERT INTO vt VALUES (%s, %s)", [(i, lit(vec(i))) for i in range(b, b + 1000)])
    stop[0] = True
    for t in ts: t.join()
    for k, q in enumerate(QS[10:15]):
        w.execute("INSERT INTO vt VALUES (%s, %s)", (40000 + k, lit(q)))
    seen = sum(1 for c in by.values() for k, q in enumerate(QS[10:15]) if nearest(c, q)[0] == 40000 + k)
    say("grow_bad", bad[0])
    say("grow_reads", "many" if bad[1] > 100 else bad[1])
    say("grow_seen", seen)
elif phase == "churn":
    # The grown rows deleted and every other row's value replaced ROUNDS times: the graph's dead nodes go back by a
    # rebuild, the reads stay exact.
    rounds = int(os.environ.get("CHURN_ROUNDS", "8"))
    by = spread()
    w = connect()
    w.execute("DELETE FROM vt WHERE id > 10000")
    ids = [r[0] for r in w.execute("SELECT id FROM vt")]
    with w.cursor() as cur:
        for r in range(rounds):
            cur.executemany("UPDATE vt SET v = %s WHERE id = %s", [(lit(vec(i * 13 + r * 50000 + 100000)), i) for i in ids])
    rows = {i: vec(i * 13 + (rounds - 1) * 50000 + 100000) for i in ids}
    say("rows", len(rows))
    # The successor replaces the graph on a commit once it is ready.
    for k in range(8):
        time.sleep(0.5)
        w.execute("UPDATE vt SET v = v WHERE id = %s", (ids[0],))
    for c in by.values():
        nearest(c, QS[0])
    time.sleep(1.5)
    wrong = sum(1 for c in by.values() for q in QS if nearest(c, q) != exact(rows, q))
    say("churn_wrong", wrong)
PY

# A sanitized build spends about 6 ms of Release time a hundredfold on each of churn's 24000 hnsw inserts: one round there.
CHURN_ROUNDS=${CHURN_ROUNDS:-$(build_sanitized 2>/dev/null && echo 1 || echo 8)}
run() { CHURN_ROUNDS=$CHURN_ROUNDS "$PY" "$T/drive.py" "$P" "$1" 2>&1; }
get() { awk -F'|' -v k="$1" '$1==k {print $2}' <<< "$2"; }

out=$(run load)
ok "$(get loaded "$out")" "ok" "3000 rows and their hnsw index made on the owner"
asks0=$(stat_sum graph_asks)
moved0=$(stat_sum moved_in)
out=$(run read)
ok "$(get shards "$out")" "4" "connections reach every shard"
ok "$(get wrong "$out")" "0" "every shard's nearest rows are the exact ones (20 probes, ef 200)"
ok "$(get moved "$out")/$(( $(stat_sum moved_in) - moved0 ))" "0/0" "a read of the hnsw index keeps its session on its shard"
views=$(stat_sum graph_views)
asks=$(( $(stat_sum graph_asks) - asks0 ))
ok "$([ "$views" -ge 60 ] && echo yes || echo "no ($views)")" "yes" "the mirrors search the owner's graph mapped as a view"
ok "$([ "$asks" -le 6 ] && echo yes || echo "no ($asks)")" "yes" "the owner is asked only until a mirror has its view"
out=$(run write)
ok "$(get seen "$out")" "24" "rows the owner inserted and deleted are in and out of every shard's next search"
out=$(run reindex)
ok "$(get wrong "$out")" "0" "after DROP INDEX and CREATE INDEX every shard searches the new graph"
asks0=$(stat_sum graph_asks)
views0=$(stat_sum graph_views)
out=$(run torn)
asks=$(( $(stat_sum graph_asks) - asks0 ))
views=$(( $(stat_sum graph_views) - views0 ))
ok "$(get torn_bad "$out")" "0" "searches beside a writer answer ten rows in distance order"
ok "$(get torn_reads "$out")" "many" "the readers ran beside the writer"
ok "$([ "$asks" -le 6 ] && [ "$views" -ge 100 ] && echo yes || echo "no (asks $asks, views $views)")" "yes" \
    "beside the writer the mirrors keep searching their views without asking the owner"
asks0=$(stat_sum graph_asks)
views0=$(stat_sum graph_views)
out=$(run grow)
asks=$(( $(stat_sum graph_asks) - asks0 ))
views=$(( $(stat_sum graph_views) - views0 ))
ok "$(get grow_bad "$out")" "0" "searches while 20000 rows grow the graph past its first windows answer ten rows in order"
ok "$(get grow_reads "$out")" "many" "the readers ran while the graph grew"
ok "$(get grow_seen "$out")" "20" "rows past the grown windows are in every shard's next search"
ok "$([ "$asks" -le 6 ] && [ "$views" -ge 100 ] && echo yes || echo "no (asks $asks, views $views)")" "yes" \
    "the mirrors map the grown windows of their view without asking the owner again"
nodes=$(stat_sum graph_nodes)
ok "$([ "$nodes" -ge 23005 ] && echo yes || echo "no ($nodes)")" "yes" "the owner's graph holds every row grown in"
out=$(run churn)
rb=$(stat_sum graph_rebuilds)
nodes=$(stat_sum graph_nodes)
rows=$(get rows "$out")
ok "$([ "$rb" -ge 1 ] && echo yes || echo "no ($rb)")" "yes" "a graph of mostly dead nodes is built again beside the old one"
ok "$([ -n "$rows" ] && [ "$nodes" -le $((rows * 3)) ] && echo yes || echo "no ($nodes nodes for $rows rows)")" "yes" \
    "20000 rows deleted and every other row updated $CHURN_ROUNDS times leave the graph at most three nodes per row"
ok "$(get churn_wrong "$out")" "0" "after the rebuild every shard's nearest rows are the exact ones"
ok "$("$BIN" stats vs 2>/dev/null | awk -F: '$1=="move_refused" {s+=$2} END {print s+0}')" "0" "no move refused"

echo ""
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
