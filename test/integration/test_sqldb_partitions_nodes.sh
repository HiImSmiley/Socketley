#!/usr/bin/env bash
# test_sqldb_partitions_nodes.sh: a partitioned table over three nodes of three shards each (plan sqldb_P61 P3).
# Each slot's participant database leads on node slot mod 3, its statements reach it over the node links, a commit
# over several of them is a two-phase one, and a read on a node that leads none of them still sees each transfer whole.
# Catches:
#   * every participant led where the database leads (no spread), or one led elsewhere not reached
#   * a sum read on a follower while transfers commit over the nodes that is not the total (a torn read)
#   * a write on a follower taken into a participant
#   * a participant's leading node stopped: its transfers lost on one side, or the table no longer written
#   * a settled commit's decision kept for good once its leader stopped: its participants asked on a node not leading them
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_partitions_nodes
T="$SOCKETLEY_TMPD"
PA=$((SL_PORT_BASE + 2480)); PBN=$((SL_PORT_BASE + 2500)); PC=$((SL_PORT_BASE + 2520))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a partitioned table over three nodes, its participants led round the nodes ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
nodes() {
    cat <<EOF
self $1
node a 127.0.0.1:$PA 127.0.0.1:$((PA + 5))
node b 127.0.0.1:$PBN 127.0.0.1:$((PBN + 5))
node c 127.0.0.1:$PC 127.0.0.1:$((PC + 5))
voters a b c
key cluster the-cluster-secret-0123456789
EOF
}
port_of() { case $1 in a) echo $PA;; b) echo $PBN;; c) echo $PC;; esac; }
for n in a b c; do
    nodes $n > "$T/$n.nodes"
    "$BIN" create sql $n -p "$(port_of $n)" --shards 3 --bind 127.0.0.1 --users "$T/users" --dir "$T/$n" \
        --nodes "$T/$n.nodes" -s >/dev/null 2>&1 || { echo "  FAIL: node $n is made: $(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
done
for n in a b c; do sql_ready "$(port_of $n)" || { echo "  FAIL: node $n does not answer"; exit 1; }; done
export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
q() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$1 user=postgres dbname=postgres" -c "$2" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
UP="a b c"
# The statement at whichever node takes it: the database's leader.
w() {
    local n out i
    for i in $(seq 1 120); do
        for n in $UP; do
            out=$(q "$(port_of $n)" "$1")
            case "$out" in *"does not lead"*|*"read-only transaction"*|*"no longer leads"*|*"is not known"*|*"could not connect"*|*"timeout expired"*|*"does not exist"*|*"leadership is moving"*|*"could not learn"*|*"no node leads"*|*"did not answer"*) continue;; esac
            LEAD=$n; echo "$out"; return 0
        done
        sleep 0.25
    done
    echo "$out"; return 1
}
LEAD=""
w "CREATE TABLE acct (id int PRIMARY KEY, bal int NOT NULL) PARTITION BY HASH (id)" >/dev/null
made=""
for i in 0 1 2 3 4 5; do made="$made$(w "CREATE TABLE acct$i PARTITION OF acct FOR VALUES WITH (MODULUS 6, REMAINDER $i)")"; done
ok "$made" "" "six leaves made over the three slots"
out=$(w "INSERT INTO acct SELECT g, 1000 FROM generate_series(1, 60) g")
ok "$out|$(w "SELECT count(*), sum(bal) FROM acct")" "|60|60000" "the leader ($LEAD) writes and reads every leaf"
D=$LEAD

# ── each slot's participant leads on node slot mod 3 ──
parts() {   # the participants' leaders, one per line: <slot> <node>
    for n in a b c; do "$BIN" $n nodes 2>/dev/null; done | tr -d '\037' |
        awk -F'\t' '$1 ~ /^[0-9]+\.[0-9]+$/ && $3=="leader" {split($1, s, "."); print s[2], $4}' | sort -u
}
want=""
for _ in $(seq 1 80); do
    got=$(parts | tr '\n' ',')
    want=$(parts | awk '{split("a b c", n, " "); printf "%s %s,", $1, n[$1 % 3 + 1]}')
    [ -n "$got" ] && [ "$got" = "$want" ] && break
    sleep 0.25
done
ok "$( [ -n "$got" ] && [ "$got" = "$want" ] && echo spread || echo "$got")" "spread" \
   "each participant leads on node slot mod 3 ($got)"
ok "$(parts | awk '{print $2}' | sort -u | wc -l | tr -d ' ')" "2" "the two participants of 3 slots lead on two nodes"

# ── a follower reads every leaf and takes no write ──
F=$(echo "a b c" | tr ' ' '\n' | grep -v "^$D$" | head -1)
got=""; for _ in $(seq 1 100); do got=$(q "$(port_of $F)" "SELECT count(*), sum(bal) FROM acct"); [ "$got" = "60|60000" ] && break; sleep 0.1; done
ok "$got" "60|60000" "follower $F reads every leaf"
ok "$(q "$(port_of $F)" "UPDATE acct SET bal = bal WHERE id = 1" | grep -o 'read-only transaction')" "read-only transaction" \
   "a write on follower $F is refused, the participants' leaders take none of it"

# ── transfers over the nodes while followers sum: each sum is the total ──
for k in 1 2 3; do
    awk -v seed=$k 'BEGIN { srand(seed); for (i = 0; i < 400; i++) { a = int(rand() * 60) + 1; b = int(rand() * 60) + 1;
        if (a == b) continue; printf "BEGIN;\nUPDATE acct SET bal = bal - 7 WHERE id = %d;\nUPDATE acct SET bal = bal + 7 WHERE id = %d;\nCOMMIT;\n", a, b } }' > "$T/w$k.sql"
done
for _ in $(seq 1 150); do echo "SELECT sum(bal) FROM acct;"; done > "$T/rc.sql"
for _ in $(seq 1 60); do printf 'BEGIN ISOLATION LEVEL REPEATABLE READ;\nSELECT sum(bal) FROM acct;\nSELECT sum(bal) FROM acct;\nCOMMIT;\n'; done > "$T/rr.sql"
transfers() {   # <writers' node> <readers' nodes...>
    local wn=$1 n k pids=""; shift
    for k in 1 2 3; do
        ( timeout 120 "$PSQL" -XAtq -v ON_ERROR_STOP=0 "host=127.0.0.1 port=$(port_of $wn) user=postgres dbname=postgres" \
              -f "$T/w$k.sql" > "$T/w$k.out" 2>&1 ) & pids="$pids $!"
    done
    for n in "$@"; do
        ( timeout 120 "$PSQL" -XAtq -v ON_ERROR_STOP=0 "host=127.0.0.1 port=$(port_of $n) user=postgres dbname=postgres" \
              -f "$T/rc.sql" > "$T/rc$n.out" 2>&1 ) & pids="$pids $!"
        ( timeout 120 "$PSQL" -XAtq -v ON_ERROR_STOP=0 "host=127.0.0.1 port=$(port_of $n) user=postgres dbname=postgres" \
              -f "$T/rr.sql" > "$T/rr$n.out" 2>&1 ) & pids="$pids $!"
    done
    wait $pids
}
FOLLOW=$(echo "a b c" | tr ' ' '\n' | grep -v "^$D$" | tr '\n' ' ')
transfers $D $FOLLOW
sums=$(cat "$T"/rc*.out "$T"/rr*.out | grep -cE '^[0-9]+$')
off=$(cat "$T"/rc*.out "$T"/rr*.out | grep -E '^[0-9]+$' | grep -vc '^60000$')
errs=$(cat "$T"/rc*.out "$T"/rr*.out | grep ERROR | grep -v 'could not serialize' | sort | uniq -c | head -3)
moved=$(w "SELECT count(*) FROM acct WHERE bal <> 1000")
ok "$(w "SELECT sum(bal) FROM acct")" "60000" "the transfers over the nodes keep the total ($moved accounts moved)"
ok "$( [ "$sums" -gt 200 ] && echo "$off${errs:+ $errs}" || echo "only $sums sums")" "0" \
   "$sums sums on the followers beside the transfers, READ COMMITTED and REPEATABLE READ, each the total"
werr=$(cat "$T"/w*.out | grep ERROR | grep -v 'could not serialize\|deadlock\|current transaction is aborted' | sort | uniq -c | head -3)
ok "$werr" "" "the writers' transfers commit, at most retried for serialization or deadlock"

# ── the node leading a participant stops: another takes its lead, the transfers before it stay whole ──
X=$(parts | awk -v d=$D '$2 != d {print $2; exit}')
XS=$(parts | awk -v x=$X '$2 == x {print $1; exit}')
# The commit index of X's participant on node $1.
xcommit() { "$BIN" $1 nodes 2>/dev/null | tr -d '\037' | awk -F'\t' -v s="$XS" '$1 ~ "^[0-9]+\\." s "$" && $5 > m {m = $5} END {print m + 0}'; }
if [ -n "$X" ]; then
    before=$(w "SELECT sum(bal) FROM acct")
    "$BIN" stop "$X" >/dev/null 2>&1
    UP=$(echo "a b c" | tr ' ' '\n' | grep -v "^$X$" | tr '\n' ' ')
    out=""
    for _ in $(seq 1 120); do out=$(w "UPDATE acct SET bal = bal + 0"); [ "$out" = "" ] && break; sleep 0.5; done
    ok "$before|$(w "SELECT count(*), sum(bal) FROM acct")" "60000|60|60000" \
       "node $X, which led a participant, stopped: another leads it and has every row"
    ok "$(w "UPDATE acct SET bal = bal")" "" "and every leaf takes writes again"
    # A transaction begun while X is away, its participant led elsewhere: X back and caught up would take the lead,
    # which ended the transaction; the lead stays while the session runs, and goes to X after it.
    mkfifo "$T/hold.in"
    ( timeout 120 "$PSQL" -XAtq -v ON_ERROR_STOP=0 "host=127.0.0.1 port=$(port_of $LEAD) user=postgres dbname=postgres" \
          < "$T/hold.in" > "$T/hold.out" 2>&1 ) & hold=$!
    exec 7>"$T/hold.in"
    printf "BEGIN;\nUPDATE acct SET bal = bal + 1 WHERE id = 1;\nUPDATE acct SET bal = bal - 1 WHERE id = 2;\nUPDATE acct SET bal = bal;\nSELECT 'began';\n" >&7
    for _ in $(seq 1 100); do grep -q began "$T/hold.out" && break; sleep 0.1; done
    "$BIN" start "$X" >/dev/null 2>&1
    UP="a b c"
    sql_ready "$(port_of $X)"
    L1=$(parts | awk -v s="$XS" '$1 == s {print $2; exit}')
    for _ in $(seq 1 200); do [ "$(xcommit "$X")" -gt 0 ] && [ "$(xcommit "$X")" -ge "$(xcommit "$L1")" ] && break; sleep 0.1; done
    # Caught up, X would be handed the lead within a tick or two: waited for, which with the session holding it never comes.
    for _ in $(seq 1 50); do [ "$(parts | awk -v s="$XS" '$1 == s {print $2; exit}')" = "$X" ] && break; sleep 0.1; done
    printf "COMMIT;\nSELECT 'done';\n" >&7
    exec 7>&-
    wait $hold
    ok "$(grep -c '^done$' "$T/hold.out")|$(grep ERROR "$T/hold.out" | head -2)" "1|" \
       "a transaction on participant $XS's lead at $L1 commits after $X, back and caught up, would have taken it"
    ok "$(w "SELECT sum(bal) FROM acct")" "60000" "and the total is kept"
    got=""; for _ in $(seq 1 120); do got=$(parts | awk -v x=$X '$2 == x' | wc -l | tr -d ' '); [ "$got" -ge 1 ] && break; sleep 0.25; done
    ok "$got" "1" "node $X back: its participant's lead goes back to it"
    transfers $D $X
    ok "$(w "SELECT sum(bal) FROM acct")|$(cat "$T"/rc$X.out "$T"/rr$X.out | grep -E '^[0-9]+$' | grep -vc '^60000$')" "60000|0" \
       "transfers again with node $X reading: the total kept, each sum on $X the total"
else
    ok "none" "a node" "a participant leads on a node other than the database's leader"
fi

# ── the decisions of settled commits go at the leader's sweep, its participants asked on the nodes leading them ──
# The leader drops a decision at its next commit over shards; one whose leader stopped is the next leader's to sweep.
"$BIN" stop "$D" >/dev/null 2>&1
UP=$(echo "a b c" | tr ' ' '\n' | grep -v "^$D$" | tr '\n' ' ')
w "SELECT count(*) FROM acct" >/dev/null
got=0
for _ in $(seq 1 150); do got=$(grep -c 'decisions of settled commits over shards erased' "$SOCKETLEY_DLOG"); [ "$got" -gt 0 ] && break; sleep 0.5; done
ok "$( [ "$got" -gt 0 ] && echo erased || echo "none erased: $(grep -c 'sweep\|op S' "$SOCKETLEY_DLOG")")" "erased" \
   "the decisions of commits over the nodes whose participants all settled are erased within a sweep"

echo
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" = 0 ]
