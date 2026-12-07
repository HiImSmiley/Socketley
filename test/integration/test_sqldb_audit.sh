#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a sql runtime's --audit (plan sql_P60 6.10, P3): each statement, or each one --rules refused, as a
# JSON record to --notify-targets, here a stream runtime's topic sql.audit read back over Kafka; psql drives the
# statements as a user does.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a statement that ran, failed or was refused missing from the topic, or there twice
#   * a record without who sent it (user, database, application, client), its fingerprint or its normalized text
#   * the result of a failed statement not its SQLSTATE, a refused one's not 42501, a good one's not ok
#   * rows not the count the command tag gives (INSERT, UPDATE) or the rows sent (SELECT)
#   * --audit refused recording statements that ran, or none of those the rules refused
#   * --audit with a value other than all or refused taken, its value not kept in the runtime's state
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_audit
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2004)); PR=$((SL_PORT_BASE + 2005)); PK=$((SL_PORT_BASE + 2006))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT
wait_port() { local p=$1 i; for i in $(seq 1 200); do ss -ltn | grep -q ":$p " && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: sql --audit, statements as records in a stream topic ==="
if [ -z "$(psql_bin)" ]; then echo "  SKIP: no psql"; exit 0; fi
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
printf 'table secret refuse="secret is closed"\n' > "$T/rules"
printf 'audit stream://ak/sql.audit\n' > "$T/targets"
printf 'audit stream://ak/sql.refused\n' > "$T/targets2"
daemon_start "$BIN"

out=$("$BIN" create sql bad -p "$P" --users "$T/users" --audit yes 2>&1); rc=$?
ok "$rc$(grep -c 'all or refused' <<<"$out")" "11" "--audit yes is refused, naming all and refused"
"$BIN" remove bad >/dev/null 2>&1

"$BIN" create stream ak -p "$PK" --anonymous --dir "$T/k" -s >/dev/null 2>&1 || { echo "  FATAL: create stream"; exit 2; }
wait_port "$PK" || { echo "  FATAL: the stream does not answer"; exit 2; }
"$BIN" ak topic create sql.audit --partitions 1 >/dev/null 2>&1 || { echo "  FATAL: topic sql.audit"; exit 2; }
"$BIN" ak topic create sql.refused --partitions 1 >/dev/null 2>&1 || { echo "  FATAL: topic sql.refused"; exit 2; }
"$BIN" create sql au -p "$P" --users "$T/users" --rules "$T/rules" --audit all --notify-targets "$T/targets" \
    --dir "$T/au" -s >/dev/null 2>&1 || { echo "  FATAL: create sql --audit all: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
"$BIN" create sql ar -p "$PR" --users "$T/users" --rules "$T/rules" --audit refused --notify-targets "$T/targets2" \
    --dir "$T/ar" -s >/dev/null 2>&1 || { echo "  FATAL: create sql --audit refused: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sql_ready "$P" && sql_ready "$PR" || { echo "  FATAL: sql does not answer"; exit 2; }

q() { PGPASSWORD=app-pw PGAPPNAME=auditor timeout 20 "$(psql_bin)" -XAtq \
        "host=127.0.0.1 port=$1 user=app dbname=postgres sslmode=disable" -c "$2" >/dev/null 2>&1; }
for port in "$P" "$PR"; do
    q "$port" "CREATE TABLE t (a int PRIMARY KEY, b text)"
    q "$port" "INSERT INTO t VALUES (1, 'x'), (2, 'y'), (3, 'z')"
    q "$port" "UPDATE t SET b = 'w' WHERE a >= 2"
    q "$port" "SELECT * FROM t WHERE a < 3"
    q "$port" "SELECT * FROM nothing_here"
    q "$port" "SELECT * FROM secret"
done

# The topic's records, as one JSON a line, once at least `want` are there.
records() { python3 - "$PK" "$HERE" "$1" "$2" <<'PY'
import sys, time
sys.path.insert(0, sys.argv[2])
import lib_kafka as k
topic, want = sys.argv[3], int(sys.argv[4])
end = time.time() + 20
vals = []
while time.time() < end:
    try:
        c = k.Conn(int(sys.argv[1]))
        _e, (idx, perr, hw, ls, recs) = k.fetch(c, topic, 0, 0)
        c.close()
        vals = [v for _b, _l, rs in k.read_batches(recs) for (_o, _k, v, _h) in rs] if perr == 0 else []
        if len(vals) >= want:
            break
    except Exception:
        pass
    time.sleep(0.3)
time.sleep(1)
sys.stdout.write("\n".join(x.decode(errors="replace") for x in vals))
PY
}

# Each statement once, in order: its result, rows, who and its normalized text.
R=$(records sql.audit 6)
SUM=$(python3 -c '
import sys, json
rs = [json.loads(l) for l in sys.stdin if l.strip()]
own = [r for r in rs if r.get("application") == "auditor"]
print(len(own))
for r in own:
    print(r["event"], r["sql"], r["result"], r["rows"], r["user"], r["database"], r["client"].rsplit(":", 1)[0] if r["client"].count(":") == 1 else r["client"], len(r["fingerprint"]),
          r["statement"].split()[0].upper(), r["at_ms"] > 1.7e12, r["took_us"] >= 0)
' <<<"$R")
ok "$(sed -n 1p <<<"$SUM")" "6" "--audit all: six statements, six records"
ok "$(sed -n 2p <<<"$SUM")" "statement au ok 0 app postgres 127.0.0.1 16 CREATE True True" \
   "CREATE TABLE: ok, who sent it, a 16-digit fingerprint, the wall clock"
ok "$(sed -n 3p <<<"$SUM" | cut -d' ' -f3,4,9)" "ok 3 INSERT" "INSERT of three rows: rows 3 from its command tag"
ok "$(sed -n 4p <<<"$SUM" | cut -d' ' -f3,4,9)" "ok 2 UPDATE" "UPDATE of two rows: rows 2"
ok "$(sed -n 5p <<<"$SUM" | cut -d' ' -f3,4,9)" "ok 2 SELECT" "SELECT of two rows: rows 2, the rows sent"
ok "$(sed -n 6p <<<"$SUM" | cut -d' ' -f3,4)" "42P01 0" "a SELECT of a missing table: its SQLSTATE"
ok "$(sed -n 7p <<<"$SUM" | cut -d' ' -f3,4)" "42501 0" "a SELECT the rules refused: 42501"
ok "$(python3 -c '
import sys, json
rs = [json.loads(l) for l in sys.stdin if l.strip()]
print([r["statement"] for r in rs if r.get("application") == "auditor"][1])' <<<"$R")" \
   'insert into t values ($1, $2)' "the statement normalized as the fingerprint groups it: lower case, constants as \$n, one VALUES row"

R2=$(records sql.refused 1)
SUM2=$(python3 -c '
import sys, json
rs = [json.loads(l) for l in sys.stdin if l.strip()]
own = [r for r in rs if r.get("application") == "auditor"]
print(len(own), own[0]["sql"] if own else "-", own[0]["result"] if own else "-")' <<<"$R2")
ok "$SUM2" "1 ar 42501" "--audit refused: the refused SELECT alone"

# The values kept in the runtime's state file, and in force after a stop and a start.
ok "$(grep -rlE '"audit": ?"all"' "$HOME" 2>/dev/null | xargs -r grep -lE '"notify_targets": ?"[^"]*targets"' | wc -l)" "1"    "the state file keeps audit all and the targets file"
"$BIN" stop au >/dev/null 2>&1; "$BIN" start au >/dev/null 2>&1
sql_ready "$P" || { echo "  FATAL: sql does not answer after a restart"; exit 2; }
q "$P" "SELECT 1 AS again"
R=$(records sql.audit 7)
ok "$(grep -c 'select \$1 as again' <<<"$R")" "1" "after a stop and a start --audit all still records"

echo ""
echo "=== Results: $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
