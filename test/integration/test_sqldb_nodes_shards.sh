#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: three sql nodes (--nodes) of two shards each (--shards 2). Each shard speaks to the same shard of
# the others on the node port plus its index, so every shard of every node listens on a port of its own; databases of
# both shards take writes at their leader and every node shows them.  psql drives it as a user does.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the shard index read only after --nodes started: every shard listens on the node port of shard 0, and all but
#     one fail to start ("the node port ... cannot be listened on: Address already in use")
#   * a shard's group that never reaches the same shard of the others: its database takes no write, or a node never
#     shows the rows
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
same() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: sql nodes of two shards each ==="
[ -n "$(psql_bin)" ] || { echo "  SKIP: no psql"; exit 0; }
daemon_isolate sqldb_nodes_shards
T="$SOCKETLEY_TMPD"
B=$((SL_PORT_BASE + 2411))
declare -A PORT=([a]=$B [b]=$((B + 10)) [c]=$((B + 20)))
trap daemon_stop EXIT
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
daemon_start "$BIN"
for n in a b c; do
    { echo "self $n"; for m in a b c; do echo "node $m 127.0.0.1:${PORT[$m]} 127.0.0.1:$((PORT[$m] + 5))"; done
      echo "voters a b c"; echo "key cluster the-cluster-secret-0123456789"; } > "$T/$n.nodes"
    "$BIN" create sql $n -p "${PORT[$n]}" --users "$T/users" --dir "$T/$n" --cache 16M --nodes "$T/$n.nodes" --shards 2 -s \
        >/dev/null 2>&1 && ok "node $n with two shards starts" || bad "node $n with two shards starts" "$(grep -i 'listened\|error' "$SOCKETLEY_DLOG" | tail -2)"
done
for n in a b c; do sql_ready "${PORT[$n]}" >/dev/null 2>&1 || bad "node $n answers" "no answer"; done
listening() { ss -Hltn 2>/dev/null | awk '{print $4}' | grep -c -E ":($1)\$"; }
for n in a b c; do
    same "node $n listens on its node port for shard 0 and on the next one for shard 1" \
        "$(listening "$((PORT[$n] + 5))|$((PORT[$n] + 6))")" "2"
done

q() { PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout 20 "$(psql_bin)" -XAtq "host=127.0.0.1 port=${PORT[$1]} user=app dbname=${3:-postgres} sslmode=disable" -c "$2" 2>&1; }
w() {   # <statement> <database>: at whichever node takes it
    local n out
    for _ in $(seq 1 80); do
        for n in a b c; do
            out=$(q "$n" "$1" "$2")
            case "$out" in *"does not lead"*|*"read-only transaction"*|*"no longer leads"*|*"is not known"*|*"could not connect"*|*"timeout expired"*|*"does not exist"*|*"leadership is moving"*|*"could not learn"*) continue;; esac
            echo "$out"; return 0
        done
        sleep 0.25
    done
    echo "$out"; return 1
}
# Databases until both shards own one: a database's shard is its number modulo the shards.
for d in d1 d2 d3 d4; do w "CREATE DATABASE $d" postgres >/dev/null; done
for d in d1 d2 d3 d4; do
    w "CREATE TABLE t (id int PRIMARY KEY, v text)" $d >/dev/null
    same "$d takes a write at its leader" "$(w "INSERT INTO t SELECT g, '$d' FROM generate_series(1, 500) g" $d)" ""
done
for d in d1 d2 d3 d4; do
    for n in a b c; do
        got=""
        for _ in $(seq 1 100); do got=$(q $n "SELECT count(*), min(v) FROM t" $d); [ "$got" = "500|$d" ] && break; sleep 0.1; done
        same "node $n shows $d's 500 rows" "$got" "500|$d"
    done
done
owners=$(for n in a b c; do "$BIN" "$n" nodes 2>/dev/null; done | awk -F'\t' '$1 ~ /^d[1-4]$/ && $3=="leader" {print $1}' | sort -u | wc -l)
same "every database has a leader among the nodes" "$owners" "4"

echo ""
echo "=== Results: $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
