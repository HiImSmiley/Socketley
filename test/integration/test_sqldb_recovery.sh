#!/bin/bash
# The sql runtime's database after kill -9 under load, eight times: every transaction a client saw committed is
# there after the restart, none is there twice, and transfers between two accounts keep their sum (a transaction
# is whole or gone).  Then kill -9 inside one commit of 200k rows over a table four times the cache, five times:
# whole or gone, whole once answered.  Writers run through psycopg (SQL_PYTHON names a python that has it).
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }

daemon_isolate sqldb_recovery
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1953))
ROUNDS=${ROUNDS:-8}

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: the sql runtime's database after kill -9 under load ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync always -s >/dev/null 2>&1
ok "$?" 0 "a runtime with --dir and --fsync always starts"

cat > "$T/load.py" <<'PY'
import sys, threading, time, psycopg
port, phase, out = int(sys.argv[1]), sys.argv[2], sys.argv[3]
dsn = f"host=127.0.0.1 port={port} user=app password=app-pw dbname=postgres sslmode=disable connect_timeout=5"
def connect(autocommit=True):
    for _ in range(200):
        try:
            return psycopg.connect(dsn, autocommit=autocommit)
        except psycopg.OperationalError:
            time.sleep(0.05)
    return psycopg.connect(dsn, autocommit=autocommit)
if phase == "setup":
    c = connect()
    c.execute("CREATE TABLE acked (id bigint PRIMARY KEY, writer int, pad text)")
    c.execute("CREATE INDEX acked_writer ON acked (writer)")
    c.execute("CREATE TABLE acct (id int PRIMARY KEY, v bigint NOT NULL)")
    c.execute("INSERT INTO acct VALUES (1, 1000000), (2, 1000000)")
    print("ready")
elif phase == "load":
    # Each writer records an id only after its COMMIT came back; the run ends when the server goes.
    base = int(sys.argv[4])
    lock = threading.Lock()
    acked = []
    def writer(w):
        try:
            c = connect()
            i = 0
            while True:
                i += 1
                rid = base + w * 1000000 + i
                c.execute("INSERT INTO acked VALUES (%s, %s, %s)", (rid, w, "x" * (i % 200)))
                with lock:
                    acked.append(rid)
        except Exception:
            return
    def mover():
        try:
            c = connect(autocommit=False)
            while True:
                c.execute("UPDATE acct SET v = v - 7 WHERE id = 1")
                c.execute("UPDATE acct SET v = v + 7 WHERE id = 2")
                c.commit()
        except Exception:
            return
    ts = [threading.Thread(target=writer, args=(w,)) for w in range(4)] + [threading.Thread(target=mover)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    with open(out, "w") as f:
        f.write("".join(f"{i}\n" for i in acked))
else:
    c = connect()
    have = {r[0] for r in c.execute("SELECT id FROM acked")}
    want = {int(x) for x in open(out).read().split()} if open(out).read().strip() else set()
    missing = len(want - have)
    total = c.execute("SELECT sum(v) FROM acct").fetchone()[0]
    dups = c.execute("SELECT count(*) - count(DISTINCT id) FROM acked").fetchone()[0]
    by_index = c.execute("SELECT count(*) FROM acked WHERE writer >= 0").fetchone()[0]
    gone = sorted(want - have)
    if gone:
        sys.stderr.write(f"missing {gone[:10]}; newest present per writer: " +
                         str([max((i for i in have if (i // 1000000) % 10 == w), default=0) for w in range(4)]) + "\n")
    print(f"{len(want)} {missing} {total} {dups} {by_index == len(have)}")
PY

ok "$("$PY" "$T/load.py" "$P" setup "$T/x" 2>&1 | tail -1)" ready "the tables are made"
all_ok=1
for r in $(seq 1 "$ROUNDS"); do
    "$PY" "$T/load.py" "$P" load "$T/acked.$r" "$((r * 10000000))" &
    LOAD=$!
    sleep "1.$((RANDOM % 9))"
    WPID=$("$BIN" stats db 2>/dev/null | sed -n 's/^pid://p')
    [ -n "$WPID" ] && kill -9 "$WPID"
    wait "$LOAD"
    "$BIN" stop db >/dev/null 2>&1
    "$BIN" start db >/dev/null 2>&1
    cat "$T"/acked.[0-9]* > "$T/acked.all"
    read -r n missing sum dups idx < <("$PY" "$T/load.py" "$P" check "$T/acked.all" 2> >(cat >&2) | tail -1)
    echo "  round $r: ${n:-?} acknowledged so far, ${missing:-?} missing, sum ${sum:-?}, ${dups:-?} twice, index whole ${idx:-?}"
    if [ "${missing:-x}" != 0 ] || [ "${sum:-x}" != 2000000 ] || [ "${dups:-x}" != 0 ] || [ "${idx:-x}" != True ] ||
       [ "${n:-0}" -lt "$r" ]; then
        all_ok=0
    fi
done
ok "$all_ok" 1 "$ROUNDS kills under load: every acknowledged row is there once, the sum holds, the index has them all"

# kill -9 in the middle of one large commit, an UPDATE of 200k rows over a table four times the cache, whose pages
# are applied a span at a time: after the restart the commit is whole or gone, whole once it was answered, and
# recovery replays it within the cache too.
"$BIN" create sql big -p "$((P + 1))" --users "$T/users" --dir "$T/big" --fsync always --cache 64M -s >/dev/null 2>&1
sql_ready "$((P + 1))" || { echo "  FAIL: the second runtime does not answer"; exit 1; }
bq() { PGPASSWORD=app-pw timeout "${2:-120}" "$(psql_bin)" -XAtq -v ON_ERROR_STOP=1 \
         "host=127.0.0.1 port=$((P + 1)) user=app dbname=postgres sslmode=disable" -c "$1" 2>&1; }
bq "CREATE TABLE w (a int PRIMARY KEY, b int, c text)" >/dev/null
for i in 0 1 2 3; do
    bq "INSERT INTO w SELECT g, 0, repeat('x', 300) FROM generate_series($((i * 200000 + 1)), $(((i + 1) * 200000))) g" >/dev/null
done
s=$(date +%s%N)
bq "UPDATE w SET b = b + 1 WHERE a % 4 = 2" 300 >/dev/null
D=$(( ($(date +%s%N) - s) / 1000000 ))
echo "    an UPDATE of 200k rows over 800k at --cache 64M takes ${D} ms"
whole=1
for k in 1 2 3 4 5; do
    L=$(echo defgh | cut -c"$k")   # this round's letter
    before=$(bq "SELECT sum(b) FROM w")
    bq "UPDATE w SET b = b + 1, c = repeat('$L', 281) WHERE a % 4 = 1" 300 >"$T/big.out" 2>&1 &
    U=$!
    if [ "$k" -lt 5 ]; then
        sleep "$(awk -v d="$D" -v k="$k" 'BEGIN { printf "%.3f", d * k / 5 / 1000 }')"
    else
        wait "$U"; answered=$?   # the last round kills once the commit was answered
    fi
    WPID=$("$BIN" stats big 2>/dev/null | sed -n 's/^pid://p')
    [ -n "$WPID" ] && kill -9 "$WPID"
    [ "$k" -lt 5 ] && { wait "$U"; answered=$?; }
    "$BIN" stop big >/dev/null 2>&1
    "$BIN" start big >/dev/null 2>&1
    sql_ready "$((P + 1))" || { whole=0; echo "  round $k: the runtime does not answer after the restart"; continue; }
    WPID=$("$BIN" stats big 2>/dev/null | sed -n 's/^pid://p')
    rss=$(( $(awk '/^VmRSS/{print $2}' "/proc/$WPID/status" 2>/dev/null || echo 0) / 1024 ))
    read -r n changed sum < <(bq "SELECT count(*), count(*) FILTER (WHERE c = repeat('$L', 281)), sum(b) FROM w" | tr '|' ' ')
    state=gone
    [ "${changed:-x}" = 200000 ] && state=whole
    echo "  round $k: killed $([ "$k" -lt 5 ] && echo "at $((k * 20)) % of the UPDATE" || echo "after its answer"), answered $([ "$answered" = 0 ] && echo yes || echo no), the commit $state ($changed rows), recovered at RSS ${rss} MB"
    if [ "${n:-x}" != 800000 ] || { [ "$changed" != 0 ] && [ "$changed" != 200000 ]; } ||
       [ "${sum:-x}" != "$(( ${before:-0} + (${changed:-0} == 200000 ? 200000 : 0) ))" ] ||
       { [ "$answered" = 0 ] && [ "$state" != whole ]; } ||
       { ! build_sanitized && [ "$rss" -ge $((64 + 256)) ]; }; then   # a sanitizer's RSS is its shadow and quarantine
        whole=0
    fi
done
ok "$whole" 1 "kill -9 inside a commit of 200k rows over four times the cache: whole or gone, whole once answered, recovered within the cache"

echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
