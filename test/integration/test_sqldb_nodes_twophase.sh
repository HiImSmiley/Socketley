#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# PREPARE TRANSACTION on three sql nodes (--nodes): two transactions prepared at a database's leader, which is then
# killed with -9. The node that leads next holds them as Postgres' promoted standby does: listed in pg_prepared_xacts,
# their locks held, COMMIT PREPARED and ROLLBACK PREPARED taken there; and every node ends with the same rows and none
# prepared.
#
# What each part would catch:
#   * a follower that applies the leader's record of a prepared transaction to its catalog tree but not to the
#     transactions it holds, so the next leader answers 42704 to COMMIT PREPARED and the transaction's part is lost
#   * a new leader that holds the prepared transaction but not its locks, letting another write the rows it changed
#   * a node that lists a transaction another node committed or rolled back, or misses one another node prepared
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

if [ -z "$(psql_bin)" ]; then echo "  SKIP: no psql"; exit 0; fi
daemon_isolate sqldb_nodes_twophase
T="$SOCKETLEY_TMPD"
PA=$((SL_PORT_BASE + 2122)) PB=$((SL_PORT_BASE + 2123)) PC=$((SL_PORT_BASE + 2124))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: prepared transactions across a leader killed on three nodes ==="
daemon_start "$BIN"
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
port_of() { case $1 in a) echo $PA;; b) echo $PB;; c) echo $PC;; esac; }
for n in a b c; do
    cat > "$T/$n.nodes" <<EOF
self $n
node a 127.0.0.1:$PA 127.0.0.1:$((PA + 10))
node b 127.0.0.1:$PB 127.0.0.1:$((PB + 10))
node c 127.0.0.1:$PC 127.0.0.1:$((PC + 10))
voters a b c
key cluster the-cluster-secret-0123456789
EOF
    "$BIN" create sql $n -p "$(port_of $n)" --users "$T/users" --dir "$T/$n" --nodes "$T/$n.nodes" \
        --max-prepared-transactions 4 -s >/dev/null 2>&1 || echo "  (node $n was not made)"
done
for n in a b c; do sql_ready "$(port_of $n)" || echo "  (node $n does not answer)"; done
q() { SQL_PSQL_TIMEOUT=15 sql_psql "$(port_of "$1")" app app-pw "${3:-shop}" "$2" | tr '\n' ' ' | sed 's/ $//'; }
leader_of() { local n; for n in a b c; do "$BIN" "$n" nodes 2>/dev/null | awk -F'\t' -v d="$1" '$1==d && $3=="leader" {f=1} END {exit !f}' && { echo "$n"; return; }; done; }
# A write at whichever node leads: tried at each until one is not refused for leading nothing.
w() {
    local n out i
    for i in $(seq 1 100); do
        for n in a b c; do
            out=$(q "$n" "$1" "${2:-shop}")
            case "$out" in *"does not lead"*|*"read-only"*|*"no longer leads"*|*"is not known"*|*"could not connect"*|*"Connection refused"*|*"server closed the connection"*|*"timed out"*|*"does not exist"*|*"leadership is moving"*|*"could not learn"*|*"too many entries"*) continue;; esac
            echo "$out"; return
        done
        sleep 0.2
    done
    echo "no node took it: $out"
}
# Until every node answers `want`, ten seconds at most: what each node answered last.
all() {   # <query> <want>
    local i n got
    for i in $(seq 1 50); do
        got=""; for n in a b c; do got="$got$n=$(q $n "$1") "; done
        [ "$got" = "a=$2 b=$2 c=$2 " ] && break
        sleep 0.2
    done
    echo "$got"
}

w "CREATE DATABASE shop" postgres >/dev/null
w "CREATE TABLE t (id int PRIMARY KEY, v text)" >/dev/null
w "INSERT INTO t SELECT g, 'x' FROM generate_series(1, 100) g" >/dev/null
# At shop's leader once it has held its lead for two seconds (the lead goes to the catalog's leader after the start).
L="" stable=0
for _ in $(seq 1 300); do
    n=$(leader_of shop)
    [ -n "$n" ] && [ "$n" = "$L" ] && stable=$((stable + 1)) || stable=0
    L=$n
    [ "$stable" -ge 20 ] && break
    sleep 0.1
done
out=$(printf '%s\n' "BEGIN;" "UPDATE t SET v = 'p' WHERE id <= 10;" "INSERT INTO t VALUES (1001, 'p');" "PREPARE TRANSACTION 'g1';" \
                    "BEGIN;" "DELETE FROM t WHERE id = 50;" "PREPARE TRANSACTION 'g2';" |
      PGPASSWORD=app-pw timeout 20 "$(psql_bin)" -XAtq -h 127.0.0.1 -p "$(port_of "$L")" -U app -d shop 2>&1)
ok "$out" "" "two transactions prepared at shop's leader, node $L"
ok "$(all "SELECT gid FROM pg_prepared_xacts ORDER BY gid" "g1 g2")" "a=g1 g2 b=g1 g2 c=g1 g2 " \
   "every node lists both, the followers as they apply the leader's records"

wp=$(ss -Hltnp "sport = :$(port_of "$L")" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
[ -n "$wp" ] && kill -9 "$wp"
N=""
for _ in $(seq 1 100); do N=$(leader_of shop); [ -n "$N" ] && [ "$N" != "$L" ] && break; sleep 0.2; done
ok "$([ -n "$N" ] && [ "$N" != "$L" ] && echo led)" led "another node leads shop after node $L is killed"
# The lead may move on from N to the catalog's leader meanwhile: what must be done at a leader goes to whichever leads.
for n in a b c; do
    [ "$n" = "$L" ] && continue
    ok "$(q "$n" "SELECT gid FROM pg_prepared_xacts ORDER BY gid")" "g1 g2" "node $n lists both prepared transactions after the kill"
done
ok "$(w "SET lock_timeout = '300ms'; UPDATE t SET v = 'w' WHERE id = 1" | grep -o 'lock timeout')" "lock timeout" \
   "the new leader holds their locks: an UPDATE of a row g1 changed waits"
ok "$(w "COMMIT PREPARED 'g1'")" "" "COMMIT PREPARED at the new leader"
ok "$(w "ROLLBACK PREPARED 'g2'")" "" "ROLLBACK PREPARED at the new leader"
"$BIN" start "$L" >/dev/null 2>&1
want="101|11|1|0"
ok "$(all "SELECT count(*), count(*) FILTER (WHERE v = 'p'), count(*) FILTER (WHERE id = 50), (SELECT count(*) FROM pg_prepared_xacts) FROM t" "$want")" \
   "a=$want b=$want c=$want " "every node, the killed one too, holds g1's rows, g2's delete undone, and none prepared"

echo ""
echo "Results: $PASS passed, $FAIL failed, $TOTAL total"
[ "$FAIL" -eq 0 ]
