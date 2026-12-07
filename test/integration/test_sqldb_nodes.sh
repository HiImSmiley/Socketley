#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Three sql runtimes as the nodes of one cluster (--nodes), driven with psql: a database made at the catalog's leader
# and found on every node, rows written at its leader and read on each follower, a write on a follower refused with
# 25006 naming the leader, a commit with both followers frozen left unanswered, the leader killed with -9 and another
# leading within 5 s with every answered commit there and writes going on, the killed node started again and caught up,
# a node stopped over two checkpoints caught up by a copy of the leader's, every database led by the catalog's leader,
# the whole cluster stopped and started with its rows, one node started alone reading what it knew committed, and a
# node with another key refused.
#
# What each part would catch:
#   * a commit answered before most nodes hold it (answered with the followers frozen, missing after the kill)
#   * a follower that takes a write, or one that refuses it without saying where the leader is
#   * a CREATE DATABASE that reaches no follower, or a follower that never reads the new database's catalog
#   * no new leader after the old one died, or one that takes writes with commit stamps before the old leader's
#   * a restarted node that does not catch up from the log, or one behind the leader's checkpoint that never does
#   * databases led from several nodes, so a client's one primary holds only some of them
#   * a large COPY on a node that looks over its own rows again at each row (quadratic), or that does not replicate
#   * VACUUM FULL on a node, whose page loads it cannot take, failing as an internal error
#   * a node started alone that applies nothing past its checkpoint, the catalog and the last commits missing
#   * a link from a node that does not hold the key taken
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_nodes
T="$SOCKETLEY_TMPD"
B=$((SL_PORT_BASE + 2101))
PA=$B PB=$((B + 10)) PC=$((B + 20)) PD=$((B + 30))
PASS=0; FAIL=0
same() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "  PASS: $1"; else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
ok()  { PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
trap 'daemon_stop' EXIT

echo "=== Integration: sql over three nodes (--nodes), each database a Raft group ==="
if [ -z "$(psql_bin)" ]; then echo "  SKIP: no psql"; exit 0; fi
daemon_start "$BIN"
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
nodes() {  # <self> [key]
    cat <<EOF
self $1
node a 127.0.0.1:$PA 127.0.0.1:$((PA + 5))
node b 127.0.0.1:$PB 127.0.0.1:$((PB + 5))
node c 127.0.0.1:$PC 127.0.0.1:$((PC + 5))
voters a b c
key cluster ${2:-the-cluster-secret-0123456789}
EOF
}
port_of() { case $1 in a) echo $PA;; b) echo $PB;; c) echo $PC;; d) echo $PD;; esac; }
for n in a b c; do
    nodes $n > "$T/$n.nodes"
    "$BIN" create sql $n -p "$(port_of $n)" --users "$T/users" --dir "$T/$n" --nodes "$T/$n.nodes" --max-tx-bytes 256M \
        -s >/dev/null 2>&1 \
        || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
UP="a b c"
q() { sql_psql "$(port_of "$1")" app app-pw "${3:-shop}" "$2"; }
# A write at whichever node leads: tried at each until one is not refused for leading nothing.
w() {   # <statement> [database] -> the answer
    local n out i
    for i in $(seq 1 60); do
        for n in $UP; do
            out=$(q "$n" "$1" "${2:-shop}")
            case "$out" in *"does not lead"*|*"read-only transaction"*|*"no longer leads"*|*"is not known"*|*"could not connect"*|*"timeout expired"*|*"does not exist"*|*"too many entries"*|*"leadership is moving"*|*"could not learn"*) continue;; esac
            echo "$out"; return 0
        done
        sleep 0.25
    done
    # What each node says of its groups' leaders and logs, so a red run shows why no node took the write.
    for n in $UP; do echo "    nodes on $n:"; "$BIN" "$n" nodes 2>&1 | sed 's/^/      /'; done >&2
    echo "$out"; return 1
}
# The first node whose `nodes` says it leads `db`.
leader_of() {
    local n; for n in $UP; do "$BIN" "$n" nodes 2>/dev/null | awk -F'\t' -v d="$1" '$1==d && $3=="leader" {f=1} END {exit !f}' && { echo "$n"; return; }; done
}
wait_rows() {   # <node> <count> -> the count it reached
    local got="" i
    for i in $(seq 1 100); do got=$(q "$1" "SELECT count(*) FROM acct"); [ "$got" = "$2" ] && break; sleep 0.1; done
    echo "$got"
}
for n in a b c; do sql_ready "$(port_of $n)" || bad "node $n answers" "no answer"; done

# A database made at the catalog's leader, on every node.
out=$(w "CREATE DATABASE shop" postgres)
same "CREATE DATABASE at the catalog's leader" "$out" ""
for n in a b c; do
    got=""
    for _ in $(seq 1 100); do got=$(q $n "SELECT 1" shop); [ "$got" = 1 ] && break; sleep 0.1; done
    same "database shop opens on node $n" "$got" "1"
done
out=$(w "CREATE DATABASE copyshop TEMPLATE shop" postgres)
case "$out" in *"CREATE DATABASE with TEMPLATE shop is not supported on a node of a cluster"*) ok "a database copied from a real template is refused";;
    *) bad "a database copied from a real template is refused" "$out";; esac
same "a database from template0 is made" "$(w "CREATE DATABASE fromzero TEMPLATE template0" postgres)" ""
out=$(w "CREATE TABLE acct (id int PRIMARY KEY, bal int NOT NULL)")
same "a table made at shop's leader" "$out" ""
out=$(w "INSERT INTO acct SELECT g, 100 FROM generate_series(1, 50) g")
same "50 rows written at the leader" "$out" ""
leaders() { for n in a b c; do "$BIN" $n nodes 2>/dev/null; done | awk -F'\t' '$3=="leader" {print $1}' | sort | tr '\n' ' '; }
got=""; for _ in $(seq 1 50); do got=$(leaders); [ "$got" = "fromzero postgres shop socketley_global " ] && break; sleep 0.1; done
same "nodes lists fromzero, shop, postgres and socketley_global on every node, one leader each" "$got" "fromzero postgres shop socketley_global "
# Every database's leader moves to the catalog's, so Postgres clients find one primary. Each database is asked for by
# name: a database whose lead is still on its way there has no leader until the catalog's leader has its votes, and the
# set of leading nodes is the one node meanwhile.
led_by() { for n in a b c; do "$BIN" $n nodes 2>/dev/null | awk -F'\t' -v n=$n '$3=="leader" {print $1 "=" n}'; done | sort | tr '\n' ' '; }
got=""; want="-"
for _ in $(seq 1 200); do
    got=$(led_by); X=$(grep -o 'socketley_global=[a-c]' <<<"$got" | cut -d= -f2)
    want="fromzero=$X postgres=$X shop=$X socketley_global=$X "
    [ -n "$X" ] && [ "$got" = "$want" ] && break; sleep 0.1
done
same "every database is led by the node that leads socketley_global" "$got" "$want"
L=$(leader_of shop)
# What the nodes said of their leads since the start, for a check below that finds the lead moved after all.
leads_log() { echo; grep -E "term [0-9]+:|tick came" "$SOCKETLEY_DLOG" | tail -24 | sed 's/^/      /'; }
for n in a b c; do same "node $n reads the 50 rows" "$(wait_rows $n 50)" "50"; done
same "the sum is alike on every node" "$(q a 'SELECT sum(bal) FROM acct')|$(q b 'SELECT sum(bal) FROM acct')|$(q c 'SELECT sum(bal) FROM acct')" "5000|5000|5000"
F=""; for n in a b c; do [ "$n" != "$L" ] && F=$n && break; done
out=$(q "$F" "INSERT INTO acct VALUES (999, 1)")
case "$out" in *"cannot execute INSERT in a read-only transaction"*"HINT:  This node follows its database's leader, node $L at 127.0.0.1:$(port_of $L)"*) ok "a write on follower $F is refused as a hot standby refuses it, naming leader $L";;
    *) bad "a write on follower $F is refused as a hot standby refuses it, naming leader $L" "$out$(leads_log)";; esac
same "SHOW transaction_read_only on follower $F and leader $L" "$(q "$F" 'SHOW transaction_read_only')|$(q "$L" 'SHOW transaction_read_only')" "on|off"
ts() { PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout 30 "$(psql_bin)" -XAtq "host=127.0.0.1 port=$(port_of $1) user=app dbname=shop target_session_attrs=$2" -c 'SELECT 1' 2>&1 | grep -c '^1$'; }
same "in_hot_standby: target_session_attrs=standby takes follower $F, not leader $L" "$(ts "$F" standby)|$(ts "$L" standby)" "1|0"
# libpq's target_session_attrs=read-write passes over the followers to the leader, by in_hot_standby.
out=$(PGPASSWORD=app-pw timeout 30 "$(psql_bin)" -XAtq "host=127.0.0.1,127.0.0.1,127.0.0.1 port=$PA,$PB,$PC user=app dbname=shop target_session_attrs=read-write" \
      -c "INSERT INTO acct VALUES (998, 2) RETURNING id" 2>&1)
same "target_session_attrs=read-write finds leader $L among a, b, c and writes there" "$out" "998"
same "the refused write left nothing" "$(q "$L" 'SELECT count(*) FROM acct WHERE id = 999')" "0"
w "DELETE FROM acct WHERE id = 998" > /dev/null

# Commits answered under load, then the leader killed: every answered one is on the new leader.
L=$(leader_of shop)
[ -n "$L" ] && ok "a node leads shop ($L)" || bad "a node leads shop" "$("$BIN" a nodes 2>&1)"
# Only an empty answer is a commit: an error the retries gave up on is no acknowledgement.
for i in $(seq 101 160); do [ -z "$(w "INSERT INTO acct VALUES ($i, 1)")" ] && echo $i; done > "$T/acked"
pids_of() { "$BIN" stats "$1" 2>/dev/null | awk -F: '/^pid:/ {print $2}' | tr ',' ' '; }
sig() {   # <signal> <node>: to its worker processes
    local p; for p in $(pids_of "$2"); do grep -qa socketley "/proc/$p/cmdline" 2>/dev/null && kill "-$1" "$p" 2>/dev/null; done
}
# Both followers frozen: a commit at the leader has no majority, so it is not answered; the leader dies with it.
# The lead may move between finding it and the freeze (to the catalog's leader): refused for that, tried again.
for _ in 1 2 3 4 5; do
    L=$(leader_of shop)
    FR=$(echo " a b c " | sed "s/ $L / /" | xargs)
    for n in $FR; do sig STOP "$n"; done
    PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout 3 "$(psql_bin)" -XAtq -h 127.0.0.1 -p "$(port_of "$L")" -U app -d shop \
        -c "INSERT INTO acct VALUES (700, 1)" > "$T/frozen.out" 2>&1
    rc=$?
    grep -qE "does not lead|no longer leads|leadership is moving" "$T/frozen.out" || break
    for n in $FR; do sig CONT "$n"; done
    sleep 1
done
[ "$rc" = 0 ] && echo 700 >> "$T/acked"
same "a commit at $L while both followers are frozen is not answered" "$rc $(head -c 300 "$T/frozen.out")" "124 "
t0=$(date +%s%N)
sig 9 "$L"
for n in $FR; do sig CONT "$n"; done
"$BIN" stop "$L" >/dev/null 2>&1
UP=$(echo " a b c " | sed "s/ $L / /" | xargs)
NL=""
for _ in $(seq 1 100); do NL=$(leader_of shop); [ -n "$NL" ] && break; sleep 0.1; done
t1=$(date +%s%N)
[ -n "$NL" ] && [ $(( (t1 - t0) / 1000000 )) -lt 5000 ] && ok "node $NL leads shop $(( (t1 - t0) / 1000000 )) ms after $L was killed" \
    || bad "a new leader within 5 s" "$NL after $(( (t1 - t0) / 1000000 )) ms"
acked=$(wc -l < "$T/acked")
# Read at the leader's commit index: a node elected a moment ago may not have applied the last terms' entries yet,
# and the lead may move on to the catalog's leader meanwhile.
ids=$(paste -sd, "$T/acked")
got=$(w "SET socketley.read = leader; SELECT coalesce(string_agg(i::text, ',' ORDER BY i), 'none') FROM unnest(ARRAY[$ids]::int[]) i WHERE NOT EXISTS (SELECT 1 FROM acct WHERE id = i)")
same "every one of the $acked answered commits is on the new leader (those missing)" "$got" "none"
out=$(w "INSERT INTO acct VALUES (500, 7)")
same "writes go on after the kill" "$out" ""
NL=$(leader_of shop)
same "the write after the kill is read on the other survivor" \
     "$(o=""; for n in $UP; do [ "$n" != "$NL" ] && o=$n; done; for _ in $(seq 1 100); do r=$(q "$o" 'SELECT bal FROM acct WHERE id = 500'); [ "$r" = 7 ] && break; sleep 0.1; done; echo "$r")" "7"

# The killed node back: it catches up from the others' logs.
"$BIN" start "$L" >/dev/null 2>&1
sql_ready "$(port_of "$L")"
UP="a b c"
want=$(q "$NL" "SELECT count(*) FROM acct")
same "the restarted node $L catches up" "$(wait_rows "$L" "$want")" "$want"

# A node stopped while the others checkpoint twice, which drops the log before: it catches up by a copy of the
# leader's checkpoint, pieces of its page file, and then by the log after it. Both checkpoint, so a lead that moves
# meanwhile is no node holding the whole log, and over SQL, which waits for the checkpoint where `checkpoint` starts it.
L=$(leader_of shop)
F=""; for n in a b c; do [ "$n" != "$L" ] && F=$n && break; done
"$BIN" stop "$F" >/dev/null 2>&1
UP=$(echo " a b c " | sed "s/ $F / /" | xargs)
w "CREATE TABLE blob (id int PRIMARY KEY, body text)" > /dev/null
w "INSERT INTO blob SELECT g, repeat(md5(g::text), 32) FROM generate_series(1, 30000) g" > /dev/null
for n in $UP; do q "$n" CHECKPOINT >/dev/null; done
w "UPDATE acct SET bal = bal + 1 WHERE id <= 10" > /dev/null
for n in $UP; do q "$n" CHECKPOINT >/dev/null; done
w "INSERT INTO acct VALUES (650, 3)" > /dev/null
sleep 0.5
before=$(grep -c "sql $F: database shop: copied its leader's checkpoint" "$SOCKETLEY_DLOG")
# Commits go on while the copy is made and sent: those after its checkpoint reach node F by the log.
( for i in $(seq 3001 3400); do q "$L" "INSERT INTO acct VALUES ($i, 1)" > /dev/null; done ) &
writer=$!
"$BIN" start "$F" >/dev/null 2>&1
sql_ready "$(port_of "$F")"
wait "$writer"
UP="a b c"
want=$(q "$L" "SELECT count(*) FROM acct")
same "node $F, stopped over two checkpoints, catches up" "$(wait_rows "$F" "$want")" "$want"
after=$(grep -c "sql $F: database shop: copied its leader's checkpoint" "$SOCKETLEY_DLOG")
[ "$after" -gt "$before" ] && ok "node $F caught up by a copy of the leader's checkpoint" \
    || bad "node $F caught up by a copy of the leader's checkpoint" "$(grep "sql $F" "$SOCKETLEY_DLOG" | tail -5)"
sum_of() { q "$1" "SELECT count(*), sum(bal), (SELECT md5(string_agg(body, '' ORDER BY id)) FROM blob) FROM acct"; }
same "node $F's rows and blobs equal the leader's" "$(sum_of "$F")" "$(sum_of "$L")"
w "INSERT INTO acct VALUES (651, 4)" > /dev/null
got=""; for _ in $(seq 1 100); do got=$(q "$F" "SELECT bal FROM acct WHERE id = 651"); [ "$got" = 4 ] && break; sleep 0.1; done
same "node $F follows the log after the copy" "$got" "4"

# SET socketley.read = 'leader': a follower's read waits for the leader's commit index (ReadIndex).
L=$(leader_of shop)
F=""; for n in a b c; do [ "$n" != "$L" ] && F=$n && break; done
O=""; for n in a b c; do [ "$n" != "$L" ] && [ "$n" != "$F" ] && O=$n; done
w "INSERT INTO acct VALUES (652, 5)" > /dev/null
same "a read through the leader on follower $F sees the commit just answered" \
     "$(q "$F" "SET socketley.read = 'leader'; SELECT bal FROM acct WHERE id = 652")" "5"
same "the same over the extended protocol" \
     "$(printf '%s\n' "SET socketley.read = 'leader';" 'SELECT bal FROM acct WHERE id = $1 \bind 652 \g' |
        PGPASSWORD=app-pw timeout 30 "$(psql_bin)" -XAtq -h 127.0.0.1 -p "$(port_of "$F")" -U app -d shop -f - 2>&1)" "5"
same "SHOW socketley.read is follower by default" "$(q "$F" "SHOW socketley.read")" "follower"
out=$(q "$F" "SET socketley.read = 'nearest'")
case "$out" in *'invalid value for parameter "socketley.read": "nearest"'*) ok "socketley.read takes follower or leader alone";;
    *) bad "socketley.read takes follower or leader alone" "$out";; esac
# Cut off from the others, a follower reads its own state, and refuses a read through the leader it cannot reach.
sig STOP "$L"; sig STOP "$O"
same "follower $F, cut off, still reads its own state" "$(q "$F" "SELECT bal FROM acct WHERE id = 652")" "5"
out=$(q "$F" "SET socketley.read = 'leader'; SELECT bal FROM acct WHERE id = 652")
sig CONT "$L"; sig CONT "$O"
case "$out" in *"could not learn its database's leader's commit index"*) ok "follower $F, cut off, refuses a read through the leader";;
    *) bad "follower $F, cut off, refuses a read through the leader" "$out";; esac
w "SELECT 1" > /dev/null
want=$(q "$L" "SELECT count(*) FROM acct")

# A COPY of 200000 rows at the leader: every row in the log (a node takes no page loads), done in seconds, on every node;
# its write set passes --max-tx-bytes / 8, where a write set elsewhere moves to pages, which a node does not either.
w "CREATE TABLE big (id int, v text)" > /dev/null
# At shop's leader once its lead has come to rest with the catalog's for two seconds (the nodes frozen above elect
# when they wake, before the leader's heartbeat reaches them) and it holds the table; a lead that moves during the COPY
# refuses it, which is tried once more at the new leader.
for try in 1 2; do
    stable=0 was=""
    for _ in $(seq 1 600); do
        L=$(leader_of shop)
        if [ -n "$L" ] && [ "$L" = "$(leader_of socketley_global)" ] && [ "$(q "$L" "SELECT count(*) FROM big")" = 0 ]; then
            [ "$L" = "$was" ] && stable=$((stable + 1)) || stable=0
            was=$L
            [ "$stable" -ge 20 ] && break
        else
            stable=0 was=""
        fi
        sleep 0.1
    done
    t0=$SECONDS
    out=$(seq 1 200000 | sed 's/$/\tsome text of a row/' |
          PGPASSWORD=app-pw timeout 120 "$(psql_bin)" -XAtq -h 127.0.0.1 -p "$(port_of "$L")" -U app -d shop -c "COPY big FROM STDIN" 2>&1)
    took=$((SECONDS - t0))
    case "$out" in *"does not lead"*|*"no longer leads"*|*"leadership is moving"*) [ "$try" = 1 ] && continue;; esac
    break
done
[ "$took" -le 20 ] && same "a COPY of 200000 rows at leader $L in ${took} s" "$out" "" \
    || bad "a COPY of 200000 rows at leader $L within 20 s" "${took} s: $out"
for n in a b c; do
    got=""; for _ in $(seq 1 100); do got=$(q $n "SELECT count(*) FROM big"); [ "$got" = 200000 ] && break; sleep 0.2; done
    same "node $n holds the 200000 copied rows" "$got" "200000"
done
out=$(w "VACUUM FULL big")
case "$out" in *"VACUUM FULL is not supported on a database that logs every row"*) ok "VACUUM FULL on a node is refused";;
    *) bad "VACUUM FULL on a node is refused" "$out";; esac
w "DROP TABLE big" > /dev/null

# The whole cluster stopped and started: the rows are where they were.
for n in a b c; do "$BIN" stop $n >/dev/null 2>&1; done
for n in a b c; do "$BIN" start $n >/dev/null 2>&1; done
for n in a b c; do sql_ready "$(port_of $n)"; done
for n in a b c; do same "node $n has the $want rows after a restart of all" "$(wait_rows $n "$want")" "$want"; done
out=$(w "INSERT INTO acct VALUES (600, 1)")
same "writes after a restart of all" "$out" ""

# A node started alone, no leader anywhere: it reads what it knew committed, the last write included.  It knows the
# write committed once the leader's next message says so: waited for on its commit index, not for half a second.
commit_on() { "$BIN" "$1" nodes 2>/dev/null | awk -F'\t' '$1 == "shop" {print $5}'; }
top=0; for n in a b c; do c=$(commit_on $n); [ "${c:-0}" -gt "$top" ] && top=$c; done
for _ in $(seq 1 100); do [ "$(commit_on a)" -ge "$top" ] 2>/dev/null && break; sleep 0.1; done
for n in a b c; do "$BIN" stop $n >/dev/null 2>&1; done
"$BIN" start a >/dev/null 2>&1
sql_ready "$PA"
UP="a"
got=""; t_end=$((SECONDS + 20))
while [ $SECONDS -lt $t_end ]; do got=$(q a "SELECT count(*) FROM acct"); [ "$got" = "$((want + 1))" ] && break; sleep 0.2; done
same "node a started alone reads the $((want + 1)) rows it knew committed" "$got" "$((want + 1))"
UP="a b c"
for n in b c; do "$BIN" start $n >/dev/null 2>&1; done
for n in b c; do sql_ready "$(port_of $n)"; done

# A node that does not hold the key is nobody.
nodes a "another-secret-0123456789abcdef" > "$T/d.nodes"
sed -i 's/^self a/self c/' "$T/d.nodes"
"$BIN" stop c >/dev/null 2>&1
"$BIN" create sql d -p "$PD" --users "$T/users" --dir "$T/d" --nodes "$T/d.nodes" -s >/dev/null 2>&1
sleep 3
grep -q "sql [ab]: a link said it is node c and its greeting does not hold the cluster's key; refused" "$SOCKETLEY_DLOG" \
    && ok "a node with another key is refused" || bad "a node with another key is refused" "$(grep -i 'greeting\|key' "$SOCKETLEY_DLOG" | tail -3)"
"$BIN" stop d >/dev/null 2>&1

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
