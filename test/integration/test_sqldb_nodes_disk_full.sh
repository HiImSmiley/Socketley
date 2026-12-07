#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Three sql nodes (--nodes), each on a small tmpfs of its own in a private mount namespace (`unshare -rm`, no
# privilege): the leader's disk fills from outside while a COPY goes to it. The leader cannot write its log any more,
# so the COPY is answered with an error at once, as is every write after it there; the two others elect a leader of
# their own and take writes; the full node, given room and started again, holds what they hold.
#
# What it would catch:
#   * a commit whose log write failed left waiting for good: the client hangs (a COPY of 200000 rows hung 120 s at
#     all three nodes of test_sqldb_nodes when the desktop's /tmp quota ran out, 2026-12-06)
#   * writes after it at that node taken into a log that is no longer written, and so never answered
#   * an answered commit missing after the full node comes back
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -z "${SL_IN_NS:-}" ]; then
    if ! unshare -rm true 2>/dev/null; then
        echo "=== Integration: sql nodes, the leader's disk full ==="
        echo "  SKIP: unshare -rm is not permitted here, so there is no private mount for the full disk"
        exit 0
    fi
    exec env SL_IN_NS=1 BIN="$BIN" unshare -rm bash "$0" "$@"
fi

. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

echo "=== Integration: sql nodes, the leader's disk full ==="
if [ -z "$(psql_bin)" ]; then echo "  SKIP: no psql"; exit 0; fi
daemon_isolate sqldb_nodes_disk_full
T="$SOCKETLEY_TMPD"
B=$((SL_PORT_BASE + 2301))
PA=$B PB=$((B + 10)) PC=$((B + 20))
PASS=0; FAIL=0
same() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "  PASS: $1"; else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
ok()  { PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
# The tmpfs mounts let go before the directories they are on are removed, or those are left in TMPDIR.
cleanup() {
    daemon_stop
    for n in a b c; do umount "$T/$n" 2>/dev/null || umount -l "$T/$n" 2>/dev/null; done
    rm -rf "$T"
}
trap cleanup EXIT
for n in a b c; do
    mkdir -p "$T/$n" && mount -t tmpfs -o size=96m tmpfs "$T/$n" || { echo "  FAIL: could not mount a small tmpfs"; exit 1; }
done

daemon_start "$BIN"
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
port_of() { case $1 in a) echo $PA;; b) echo $PB;; c) echo $PC;; esac; }
for n in a b c; do
    cat > "$T/$n.nodes" <<EOF
self $n
node a 127.0.0.1:$PA 127.0.0.1:$((PA + 5))
node b 127.0.0.1:$PB 127.0.0.1:$((PB + 5))
node c 127.0.0.1:$PC 127.0.0.1:$((PC + 5))
voters a b c
key cluster the-cluster-secret-0123456789
EOF
    "$BIN" create sql $n -p "$(port_of $n)" --users "$T/users" --dir "$T/$n/db" --nodes "$T/$n.nodes" --cache 4M -s \
        >/dev/null 2>&1 || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
UP="a b c"
q() { sql_psql "$(port_of "$1")" app app-pw "${3:-shop}" "$2"; }
w() {   # <statement> [database]: at whichever node takes it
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
leader_of() { local n; for n in $UP; do "$BIN" "$n" nodes 2>/dev/null | awk -F'\t' -v d="$1" '$1==d && $3=="leader" {f=1} END {exit !f}' && { echo "$n"; return; }; done; }
for n in a b c; do sql_ready "$(port_of $n)" || bad "node $n answers" "no answer"; done

same "CREATE DATABASE at the catalog's leader" "$(w "CREATE DATABASE shop" postgres)" ""
for n in a b c; do for _ in $(seq 1 100); do [ "$(q $n 'SELECT 1')" = 1 ] && break; sleep 0.1; done; done
w "CREATE TABLE t (id int PRIMARY KEY, v text)" > /dev/null
same "the first rows written" "$(w "INSERT INTO t SELECT g, 'r' FROM generate_series(1, 1000) g")" ""
L=""; for _ in $(seq 1 100); do L=$(leader_of shop); [ -n "$L" ] && break; sleep 0.1; done
[ -n "$L" ] && ok "node $L leads shop" || bad "a node leads shop" "$("$BIN" a nodes 2>&1)"

# The rest of L's disk taken from outside, to the last block it gives.
dd if=/dev/zero of="$T/$L/filler" bs=1M 2>/dev/null
dd if=/dev/zero of="$T/$L/filler" bs=4k oflag=append conv=notrunc 2>/dev/null
same "node $L's disk is full" "$(df --output=avail "$T/$L" | tail -1 | tr -d ' ')" "0"

t0=$SECONDS
out=$(seq 1001 201000 | sed 's/$/\tsome text of a row/' |
      PGPASSWORD=app-pw timeout 60 "$(psql_bin)" -XAtq -h 127.0.0.1 -p "$(port_of "$L")" -U app -d shop -c "COPY t FROM STDIN" 2>&1)
rc=$?
took=$((SECONDS - t0))
[ "$rc" -ne 124 ] && [ "$took" -le 15 ] && [ -n "$out" ] && ok "a COPY at the full leader $L is answered with an error in ${took} s: $out" \
    || bad "a COPY at the full leader $L is answered with an error within 15 s" "${took} s, rc=$rc: $out"
# The pages the COPY loaded are given back when it fails, so the disk is filled again; and the write after it is
# larger than the room the log's segment keeps ahead, so the log itself cannot take it.
dd if=/dev/zero of="$T/$L/filler2" bs=1M 2>/dev/null
dd if=/dev/zero of="$T/$L/filler2" bs=4k oflag=append conv=notrunc 2>/dev/null
t0=$SECONDS
out=$(PGPASSWORD=app-pw timeout 30 "$(psql_bin)" -XAtq -h 127.0.0.1 -p "$(port_of "$L")" -U app -d shop \
      -c "INSERT INTO t SELECT g, repeat('after', 200) FROM generate_series(300000, 320000) g" 2>&1)
rc=$?
took=$((SECONDS - t0))
[ "$rc" -ne 124 ] && [ "$took" -le 5 ] && [ -n "$out" ] && ok "a write after it at $L is answered with an error in ${took} s: $out" \
    || bad "a write after it at $L is answered with an error within 5 s" "${took} s, rc=$rc: $out"

# The two others lead without it and take writes.
UP=""; for n in a b c; do [ "$n" != "$L" ] && UP="$UP $n"; done
acked=$(w "SELECT count(*) FROM t")
same "the others take a write" "$(w "INSERT INTO t VALUES (400000, 'others')")" ""
want=$(w "SELECT count(*), md5(string_agg(v || id, ',' ORDER BY id)) FROM t")
case "$acked" in ''|*[!0-9]*) bad "the others read shop" "$acked";; *) [ "$acked" -ge 1000 ] && ok "the others hold the first 1000 rows ($acked)" || bad "the others hold the first 1000 rows" "$acked";; esac

# Room given back, the full node started again: it holds what the others hold.
"$BIN" stop "$L" >/dev/null 2>&1
rm -f "$T/$L/filler" "$T/$L/filler2"
"$BIN" start "$L" >/dev/null 2>&1
sql_ready "$(port_of "$L")"
got=""; for _ in $(seq 1 150); do got=$(q "$L" "SELECT count(*), md5(string_agg(v || id, ',' ORDER BY id)) FROM t"); [ "$got" = "$want" ] && break; sleep 0.2; done
same "node $L, started again with room, holds what the others hold" "$got" "$want"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
