#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Three sql runtimes as the nodes of one cluster (--nodes) with --max-tx-bytes 16M, driven with psql: one transaction
# writes far past the size at which its rows move to pages (inserts, then updates and deletes of the same keys, and a
# savepoint rolled back over some of them), it commits, the leader is killed with -9, and the new leader, the other
# survivor and the killed node started again all hold the same rows as the leader answered.
#
# What each part would catch:
#   * a large transaction on a node refused 54000, its rows kept in memory as if it could not move them to pages
#   * a commit whose log entry names the pages of its moved rows, which no other node holds: followers miss its rows
#   * the rows read back from the pages ordered wrongly against the transaction's later changes of the same keys
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_nodes_spill
T="$SOCKETLEY_TMPD"
B=$((SL_PORT_BASE + 2201))
PA=$B PB=$((B + 10)) PC=$((B + 20))
PASS=0; FAIL=0
same() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "  PASS: $1"; else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
ok()  { PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
trap 'daemon_stop' EXIT

echo "=== Integration: a transaction past --max-tx-bytes / 8 on three nodes, its leader killed after the commit ==="
if [ -z "$(psql_bin)" ]; then echo "  SKIP: no psql"; exit 0; fi
daemon_start "$BIN"
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
nodes() {  # <self>
    cat <<EOF
self $1
node a 127.0.0.1:$PA 127.0.0.1:$((PA + 5))
node b 127.0.0.1:$PB 127.0.0.1:$((PB + 5))
node c 127.0.0.1:$PC 127.0.0.1:$((PC + 5))
voters a b c
key cluster the-cluster-secret-0123456789
EOF
}
port_of() { case $1 in a) echo $PA;; b) echo $PB;; c) echo $PC;; esac; }
for n in a b c; do
    nodes $n > "$T/$n.nodes"
    "$BIN" create sql $n -p "$(port_of $n)" --users "$T/users" --dir "$T/$n" --nodes "$T/$n.nodes" --max-tx-bytes 16M \
        -s >/dev/null 2>&1 \
        || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
UP="a b c"
q() { sql_psql "$(port_of "$1")" app app-pw "${3:-shop}" "$2"; }
w() {   # <statement> [database] -> the answer, at whichever node leads
    local n out i
    for i in $(seq 1 60); do
        for n in $UP; do
            out=$(q "$n" "$1" "${2:-shop}")
            case "$out" in *"does not lead"*|*"read-only transaction"*|*"no longer leads"*|*"is not known"*|*"could not connect"*|*"timeout expired"*|*"does not exist"*|*"leadership is moving"*|*"could not learn"*) continue;; esac
            echo "$out"; return 0
        done
        sleep 0.25
    done
    echo "$out"; return 1
}
leader_of() {
    local n; for n in $UP; do "$BIN" "$n" nodes 2>/dev/null | awk -F'\t' -v d="$1" '$1==d && $3=="leader" {f=1} END {exit !f}' && { echo "$n"; return; }; done
}
pids_of() { "$BIN" stats "$1" 2>/dev/null | awk -F: '/^pid:/ {print $2}' | tr ',' ' '; }
for n in a b c; do sql_ready "$(port_of $n)" || bad "node $n answers" "no answer"; done

same "CREATE DATABASE at the catalog's leader" "$(w "CREATE DATABASE shop" postgres)" ""
for n in a b c; do
    got=""; for _ in $(seq 1 100); do got=$(q $n "SELECT 1"); [ "$got" = 1 ] && break; sleep 0.1; done
    same "database shop opens on node $n" "$got" "1"
done
same "a table at shop's leader" "$(w "CREATE TABLE big (id int PRIMARY KEY, body text NOT NULL)")" ""
same "rows before the transaction" "$(w "INSERT INTO big SELECT g, 'before' FROM generate_series(1, 1000) g")" ""
# Shop's lead moves to the catalog's leader after it is made: the transaction goes there once it has.
for _ in $(seq 1 300); do L=$(leader_of shop); [ -n "$L" ] && [ "$L" = "$(leader_of socketley_global)" ] && break; sleep 0.1; done
[ -n "$L" ] && ok "a node leads shop ($L)" || bad "a node leads shop" "$("$BIN" a nodes 2>&1)"

# About 40 MB of rows in one transaction, 20 times the 2 MB at which they move to pages; then changes of moved keys
# that must win over them, and a savepoint whose changes go.
out=$(PGPASSWORD=app-pw timeout 120 "$(psql_bin)" -XAtq -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$(port_of "$L")" -U app -d shop 2>&1 <<'EOF'
BEGIN;
INSERT INTO big SELECT g, repeat(md5(g::text), 6) FROM generate_series(1001, 200000) g;
UPDATE big SET body = 'updated' WHERE id % 1000 = 7;
DELETE FROM big WHERE id % 1000 = 9;
DELETE FROM big WHERE id <= 100;
SAVEPOINT s;
INSERT INTO big SELECT g, repeat('s', 200) FROM generate_series(200001, 260000) g;
UPDATE big SET body = 'rolled back' WHERE id % 1000 = 11;
ROLLBACK TO SAVEPOINT s;
SAVEPOINT t;
INSERT INTO big SELECT g, repeat('t', 200) FROM generate_series(260001, 300000) g;
UPDATE big SET body = 'kept' WHERE id % 1000 = 13;
DELETE FROM big WHERE id BETWEEN 260001 AND 260100;
RELEASE SAVEPOINT t;
COMMIT;
EOF
)
same "a transaction of about 40 MB commits at leader $L" "$out" ""
# What the leader answered: the same on every node, and as the statements say.
sum_of() { q "$1" "SELECT count(*), count(*) FILTER (WHERE body = 'updated'), count(*) FILTER (WHERE body = 'kept'), count(*) FILTER (WHERE body = 'rolled back'), md5(string_agg(id::text || body, ',' ORDER BY id)) FROM big"; }
want=$(sum_of "$L")
case "$want" in "239601|199|238|0|"*) ok "leader $L holds the transaction's rows as its statements left them ($want)";;
    *) bad "leader $L holds the transaction's rows as its statements left them" "$want";; esac
for n in a b c; do
    [ "$n" = "$L" ] && continue
    got=""; for _ in $(seq 1 100); do got=$(sum_of $n); [ "$got" = "$want" ] && break; sleep 0.2; done
    same "follower $n holds the leader's rows" "$got" "$want"
done

# The leader killed with -9 right after: the new leader and the other survivor hold the same rows.
for p in $(pids_of "$L"); do grep -qa socketley "/proc/$p/cmdline" 2>/dev/null && kill -9 "$p" 2>/dev/null; done
"$BIN" stop "$L" >/dev/null 2>&1
UP=$(echo " a b c " | sed "s/ $L / /" | xargs)
# An election after a kill: a loaded machine can hold it well past its failure timeout.
NL=""; for _ in $(seq 1 600); do NL=$(leader_of shop); [ -n "$NL" ] && break; sleep 0.1; done
[ -n "$NL" ] && ok "node $NL leads shop after $L was killed" || bad "a new leader after the kill" "none"
for n in $UP; do same "survivor $n holds the rows after the kill" "$(sum_of $n)" "$want"; done
same "writes go on at the new leader" "$(w "UPDATE big SET body = 'after' WHERE id = 150")" ""

# The killed node back: it catches up, its rows equal the new leader's.
"$BIN" start "$L" >/dev/null 2>&1
sql_ready "$(port_of "$L")"
UP="a b c"
want=$(sum_of "$NL")
got=""; for _ in $(seq 1 150); do got=$(sum_of "$L"); [ "$got" = "$want" ] && break; sleep 0.2; done
same "the restarted node $L holds the new leader's rows" "$got" "$want"

echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
