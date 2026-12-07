#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Three sql nodes (--nodes): the node that leads the catalog comes back without a database's files, so it must copy
# that database's checkpoint while every database's lead is handed to it. The lead waits for the copy: the database's term does
# not climb while it is made, writes are taken meanwhile, and the node leads the database once it holds it.
#
# What it would catch:
#   * a hand-over to a node that is copying, which hands the lead straight back, so the lead goes round between the
#     two and writes are refused as "leadership is moving" until the copy ends (or for good, when it never does)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_nodes_copy_lead
T="$SOCKETLEY_TMPD"
B=$((SL_PORT_BASE + 2201))
PA=$B PB=$((B + 10)) PC=$((B + 20))
PASS=0; FAIL=0
same() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "  PASS: $1"; else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
ok()  { PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
trap 'daemon_stop' EXIT

echo "=== Integration: sql nodes, the catalog's leader copying a database it is handed ==="
if [ -z "$(psql_bin)" ]; then echo "  SKIP: no psql"; exit 0; fi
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
    "$BIN" create sql $n -p "$(port_of $n)" --users "$T/users" --dir "$T/$n" --nodes "$T/$n.nodes" -s >/dev/null 2>&1 \
        || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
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
    for n in $UP; do echo "    nodes on $n:"; "$BIN" "$n" nodes 2>&1 | sed 's/^/      /'; done >&2
    echo "$out"; return 1
}
# The node whose `nodes` says it leads <db>, asked of the nodes in UP.
leader_of() { local n; for n in $UP; do "$BIN" "$n" nodes 2>/dev/null | awk -F'\t' -v d="$1" '$1==d && $3=="leader" {f=1} END {exit !f}' && { echo "$n"; return; }; done; }
term_on() { "$BIN" "$1" nodes 2>/dev/null | awk -F'\t' -v d="$2" '$1==d {print $2}'; }
for n in a b c; do sql_ready "$(port_of $n)" || bad "node $n answers" "no answer"; done

same "CREATE DATABASE at the catalog's leader" "$(w "CREATE DATABASE shop" postgres)" ""
for n in a b c; do for _ in $(seq 1 100); do [ "$(q $n 'SELECT 1')" = 1 ] && break; sleep 0.1; done; done
w "CREATE TABLE blob (id int PRIMARY KEY, body text)" > /dev/null
same "the blob rows written" "$(w "INSERT INTO blob SELECT g, repeat(md5(g::text), 32) FROM generate_series(1, 30000) g")" ""
one_lead() { for n in a b c; do "$BIN" $n nodes 2>/dev/null | awk -F'\t' -v n=$n '$3=="leader" {print n}'; done | sort -u | wc -l; }
for _ in $(seq 1 100); do [ "$(one_lead)" = 1 ] && break; sleep 0.1; done
G=$(leader_of socketley_global)
[ -n "$G" ] && ok "node $G leads the catalog" || bad "a node leads the catalog" "$("$BIN" a nodes 2>&1)"

# Every node checkpoints twice, which drops the log before: a node without shop's files must copy a checkpoint. Over
# SQL, which waits for the checkpoint where `checkpoint` starts it.
for n in a b c; do q "$n" CHECKPOINT >/dev/null; done
w "UPDATE blob SET body = 'x' || body WHERE id <= 10" > /dev/null
for n in a b c; do q "$n" CHECKPOINT >/dev/null; done
oid=$(q "$G" "SELECT oid FROM pg_database WHERE datname = 'shop'" postgres)
[ -d "$T/$G/db/$oid/raft" ] && ok "shop's files on node $G are in db/$oid" || bad "shop's files on node $G are in db/$oid" "$(ls "$T/$G/db" 2>&1)"
# All three stopped, G's shop files gone; G started first and then Y: G, campaigning since its start, takes the
# catalog (their logs of it alike), Y takes shop, which G holds nothing of, so shop's lead is handed to a G copying it.
for n in a b c; do "$BIN" stop "$n" >/dev/null 2>&1; done
rm -rf "${T:?}/$G/db/$oid"
Y=""; H=""; for n in a b c; do [ "$n" != "$G" ] && { [ -z "$Y" ] && Y=$n || H=$n; }; done
before=$(grep -c "sql $G: database shop: copied its leader's checkpoint" "$SOCKETLEY_DLOG")
"$BIN" start "$G" >/dev/null 2>&1
sql_ready "$(port_of "$G")"
sleep 2
UP="$G $Y"
reached=""
for try in 1 2 3 4; do
    "$BIN" start "$Y" >/dev/null 2>&1
    sql_ready "$(port_of "$Y")"
    cl=""; for _ in $(seq 1 100); do cl=$(leader_of socketley_global); [ -n "$cl" ] && break; sleep 0.1; done
    if [ "$cl" = "$G" ] && [ "$(grep -c "sql $G: database shop: copied its leader's checkpoint" "$SOCKETLEY_DLOG")" = "$before" ]; then reached=$try; break; fi
    "$BIN" stop "$Y" >/dev/null 2>&1
    sleep 1
done
[ -n "$reached" ] && ok "node $G leads the catalog while it copies shop (start $reached of $Y)" \
    || bad "node $G leads the catalog while it copies shop" "the catalog's leader: '$cl'"
t0=$(term_on "$Y" shop)
# Writes while G copies and after: taken at whichever node leads shop, none refused for long.
take() { local n; for n in $UP; do [ -z "$(q "$n" "$1")" ] && return 0; done; return 1; }
took=0; first=""; ts=$(date +%s%N)
for i in $(seq 1 100); do
    take "INSERT INTO blob VALUES ($((40000 + i)), 'w')" && { took=$((took + 1)); [ -z "$first" ] && first=$(( ($(date +%s%N) - ts) / 1000000 )); }
    [ "$(leader_of shop)" = "$G" ] && [ "$(q "$G" 'SHOW transaction_read_only')" = off ] && [ "$took" -ge 5 ] && break
    sleep 0.2
done
t1=$(term_on "$G" shop)
after=$(grep -c "sql $G: database shop: copied its leader's checkpoint" "$SOCKETLEY_DLOG")
[ "$after" -gt "$before" ] && ok "node $G copied shop's checkpoint" \
    || bad "node $G copied shop's checkpoint" "$(grep "sql $G" "$SOCKETLEY_DLOG" | tail -4)"
same "node $G leads shop once it holds it" "$(leader_of shop)" "$G"
# The lead going round shows in the term below; how soon the first write lands follows the machine's load.
same "writes are taken while $G copies (first after ${first:-none} ms)" "$([ -n "$first" ] && echo yes)" "yes"
# One election of Y and one hand-over to G: two terms at most past the one Y led in.
same "shop's term went up by at most 2 while $G copied (from ${t0:-?} to ${t1:-?})" "$([ -n "$t0" ] && [ -n "$t1" ] && [ $((t1 - t0)) -le 2 ] && echo yes)" "yes"
"$BIN" start "$H" >/dev/null 2>&1
sql_ready "$(port_of "$H")"
UP="a b c"
want=$(q "$G" "SELECT count(*), md5(string_agg(body, '' ORDER BY id)) FROM blob")
for n in $Y $H; do
    got=""; for _ in $(seq 1 100); do got=$(q "$n" "SELECT count(*), md5(string_agg(body, '' ORDER BY id)) FROM blob"); [ "$got" = "$want" ] && break; sleep 0.1; done
    same "node $n holds what $G holds" "$got" "$want"
done

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
