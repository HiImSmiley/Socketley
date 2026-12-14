#!/usr/bin/env bash
# Integration test: the TS.* commands (Redis 8's time series) as Redis 8.12 answers them.
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   THE MODULE'S OWN SPELLING.  A sample's value is written as the module writes it (NaN, 1E16, 5E-1), its errors
#   carry "TSDB:", and the options are found wherever they stand.  Every expected answer below was taken from a
#   Redis 8.12.2 server.
#
#   THE AGGREGATORS.  avg, twa and the NaN-aware counts are the ones an implementation gets subtly wrong: twa leans
#   on the samples around a bucket, and countnan counts what every other aggregator skips.
#
#   THE COMPACTION RULE.  A rule made on a series that has samples aggregates only what comes after it, writes a
#   bucket once a later one begins, and LATEST shows the bucket still filling.
#
#   THE FILTERS ACROSS SHARDS.  TS.MGET, TS.MRANGE and TS.QUERYINDEX name no key, so under --shards every shard is
#   asked and the parts put together: a series on any shard is found, in key order.
#
#   AND WHAT OUTLIVES THE PROCESS.  Series, their labels and their rules come back after a restart, a follower
#   replays the leader (a "*" timestamp as the leader chose it), and a sample wakes a blocked TS.READ.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"

echo "=== Integration: TS.* as Redis 8 answers it ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  SKIP: redis-cli required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); [ -n "${1:-}" ] && echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }

P=$((SL_PORT_BASE+2030))
PS=$((SL_PORT_BASE+2031))
PL=$((SL_PORT_BASE+2036))
PF=$((SL_PORT_BASE+2037))
WORK=$(mktemp -d)
daemon_isolate cacher8ts
trap 'daemon_stop 2>/dev/null || true; rm -rf "$WORK"' EXIT
daemon_start "$BIN"

wait_up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" PING 2>/dev/null | grep -q PONG && return 0; sleep 0.2; done; return 1; }

"$BIN" create cache rt_c -p "$P" --persistent "$WORK/one.rdb" -s >/dev/null 2>&1
"$BIN" create cache rt_s -p "$PS" --shards 4 --persistent "$WORK/four.rdb" -s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes up" "nothing answered PING on $P"
wait_up "$PS" || bad "the sharded cache comes up" "nothing answered PING on $PS"

CUR=$P
rc()  { redis-cli -p "$CUR" "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }
rc3() { redis-cli -p "$CUR" -3 --no-raw "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }

# The reference's answers, asked again of whichever cache CUR names (keys under one tag, for the sharded one).
golden() {
    local t=$1
    rc FLUSHALL >/dev/null
    echo "--- samples, values and duplicates ---"
    eq "TS.CREATE" "$(rc TS.CREATE "${t}temp:1" RETENTION 0 LABELS sensor temp room kitchen)" "OK"
    rc TS.CREATE "${t}temp:2" UNCOMPRESSED CHUNK_SIZE 128 DUPLICATE_POLICY max LABELS sensor temp room hall >/dev/null
    rc TS.CREATE "${t}hum:1" LABELS sensor hum room kitchen >/dev/null
    eq "TS.MADD answers each sample, a NaN too" \
        "$(rc TS.MADD "${t}temp:1" 1000 20.5 "${t}temp:1" 2000 21 "${t}temp:1" 3000 nan "${t}temp:1" 4000 23.25 "${t}temp:1" 11000 19)" \
        "1000 2000 3000 4000 11000"
    eq "a duplicate under MAX keeps the larger" \
        "$(rc TS.MADD "${t}temp:2" 1000 18 "${t}temp:2" 2500 19.5 "${t}temp:2" 2500 17 "${t}temp:2" 9000 22)" "1000 2500 2500 9000"
    rc TS.ADD "${t}hum:1" 1000 40 >/dev/null
    eq "ON_DUPLICATE for one sample" "$(rc TS.ADD "${t}hum:1" 5000 45 ON_DUPLICATE last)" "5000"
    eq "TS.GET" "$(rc TS.GET "${t}temp:1")" "11000 19"
    eq "TS.RANGE, NaN by name" "$(rc TS.RANGE "${t}temp:1" - +)" "1000 20.5 2000 21 3000 NaN 4000 23.25 11000 19"
    eq "TS.REVRANGE with COUNT" "$(rc TS.REVRANGE "${t}temp:1" - + COUNT 2)" "11000 19 4000 23.25"
    eq "avg skips the NaN" "$(rc TS.RANGE "${t}temp:1" - + AGGREGATION avg 5000)" "0 21.583333333333332 10000 19"
    eq "twa with EMPTY buckets drawn between neighbours" \
        "$(rc TS.RANGE "${t}temp:1" 0 12000 AGGREGATION twa 5000 EMPTY)" "0 21.986607142857142 5000 21.125 10000 19.30357142857143"
    eq "countnan and countall side by side" \
        "$(rc TS.RANGE "${t}temp:1" - + AGGREGATION countnan,countall 5000)" "0 1 4 10000 0 1"
    eq "FILTER_BY_VALUE" "$(rc TS.RANGE "${t}temp:2" - + FILTER_BY_VALUE 18 20)" "1000 18 2500 19.5"
    rc TS.ADD "${t}temp:2" 2500 30 >/dev/null
    eq "a later, larger duplicate wins under MAX" "$(rc TS.RANGE "${t}temp:2" 2500 2500)" "2500 30"
    case "$(rc TS.ADD "${t}temp:1" 2000 1)" in "ERR TSDB: Error at upsert, update is not supported when DUPLICATE_POLICY is set to BLOCK mode"*)
        ok "BLOCK refuses a duplicate" ;; *) bad "block" "expected the BLOCK refusal" "got: $(rc TS.ADD "${t}temp:1" 2000 1)" ;; esac
    rc TS.INCRBY "${t}counter" 5 TIMESTAMP 100 >/dev/null
    rc TS.DECRBY "${t}counter" 2 TIMESTAMP 100 >/dev/null
    rc TS.INCRBY "${t}counter" 1.5 TIMESTAMP 200 >/dev/null
    eq "TS.INCRBY and TS.DECRBY" "$(rc TS.RANGE "${t}counter" - +)" "100 3 200 4.5"
    eq "TS.DEL counts what it took" "$(rc TS.DEL "${t}temp:1" 0 2000)" "2"
    eq "and it is gone" "$(rc TS.RANGE "${t}temp:1" - +)" "3000 NaN 4000 23.25 11000 19"
    echo "--- filters ---"
    eq "TS.MGET" "$(rc TS.MGET FILTER sensor=temp)" "${t}temp:1  11000 19 ${t}temp:2  9000 22"
    eq "TS.MGET WITHLABELS" "$(rc TS.MGET WITHLABELS FILTER room=kitchen)" \
        "${t}hum:1 sensor hum room kitchen 5000 45 ${t}temp:1 sensor temp room kitchen 11000 19"
    eq "TS.MRANGE GROUPBY REDUCE" "$(rc TS.MRANGE - + FILTER 'room=(kitchen,hall)' GROUPBY room REDUCE max)" \
        "room=hall  1000 18 2500 30 9000 22 room=kitchen  1000 40 3000 NaN 4000 23.25 5000 45 11000 19"
    eq "EXCLUDEEMPTY leaves out a series with nothing in range" \
        "$(rc TS.MRANGE 0 2000 EXCLUDEEMPTY FILTER sensor=temp)" "${t}temp:2  1000 18"
    eq "EXCLUDEEMPTY refused beside GROUPBY" "$(rc TS.MRANGE - + FILTER sensor=temp GROUPBY room REDUCE max EXCLUDEEMPTY)" \
        "ERR TSDB: EXCLUDEEMPTY is not allowed with GROUPBY"
    eq "TS.QUERYINDEX" "$(rc TS.QUERYINDEX sensor=temp room!=hall)" "${t}temp:1"
    eq "TS.QUERYLABELS VALUES" "$(rc TS.QUERYLABELS VALUES room)" "hall kitchen"
    eq "TS.NRANGE lines keys up by timestamp" "$(rc TS.NRANGE 2 "${t}temp:1" "${t}temp:2" 0 10000)" \
        "1000 NaN 18 2500 NaN 30 3000 NaN NaN 4000 23.25 NaN 9000 NaN 22"
    echo "--- compaction ---"
    rc TS.CREATE "${t}avg:temp:1" >/dev/null
    eq "TS.CREATERULE" "$(rc TS.CREATERULE "${t}temp:1" "${t}avg:temp:1" AGGREGATION avg 5000)" "OK"
    rc TS.ADD "${t}temp:1" 12000 21 >/dev/null
    rc TS.ADD "${t}temp:1" 16000 25 >/dev/null
    eq "a closed bucket of what came after the rule" "$(rc TS.RANGE "${t}avg:temp:1" - +)" "10000 21"
    eq "LATEST shows the bucket still filling" "$(rc TS.GET "${t}avg:temp:1" LATEST)" "15000 25"
    eq "a second source is refused" "$(rc TS.CREATERULE "${t}temp:1" "${t}avg:temp:1" AGGREGATION avg 5000)" \
        "ERR TSDB: the destination key already has a src rule"
    eq "TS.DELETERULE of no rule" "$(rc TS.DELETERULE "${t}temp:1" "${t}nosuch")" "ERR TSDB: compaction rule does not exist"
    echo "--- refusals and the type ---"
    eq "a bad timestamp" "$(rc TS.ADD "${t}temp:1" abc 1)" "ERR TSDB: invalid timestamp"
    eq "a bad value" "$(rc TS.ADD "${t}temp:1" 5 abc)" "ERR TSDB: invalid value"
    eq "a key that exists" "$(rc TS.CREATE "${t}temp:1")" "ERR TSDB: key already exists"
    eq "a key that does not" "$(rc TS.RANGE "${t}nosuch" - +)" "ERR TSDB: the key does not exist"
    eq "TYPE" "$(rc TYPE "${t}temp:1")" "TSDB-TYPE"
    eq "OBJECT ENCODING" "$(rc OBJECT ENCODING "${t}temp:1")" "raw"
    eq "TS.INFO's fields" "$(rc TS.INFO "${t}temp:2" | sed 's/memoryUsage [0-9]*/memoryUsage M/')" \
        "totalSamples 3 memoryUsage M firstTimestamp 1000 lastTimestamp 9000 retentionTime 0 chunkCount 1 chunkSize 128 chunkType uncompressed duplicatePolicy max labels sensor temp room hall sourceKey  rules  ignoreMaxTimeDiff 0 ignoreMaxValDiff 0"
    eq "RESP3 TS.GET answers a double" "$(rc3 TS.GET "${t}temp:2")" "1) (integer) 9000 2) (double) 22"
}

echo "=== one shard ==="
CUR=$P; golden ""
echo "=== four shards, keys under one tag ==="
CUR=$PS; golden "{t}"

echo "=== four shards: the filters gather every shard ==="
CUR=$PS
rc FLUSHALL >/dev/null
for k in a b c d e f g h i j; do rc TS.ADD "s_$k" 1 1 LABELS grp all name "$k" >/dev/null; done
eq "TS.QUERYINDEX finds a series on every shard" "$(rc TS.QUERYINDEX grp=all)" "s_a s_b s_c s_d s_e s_f s_g s_h s_i s_j"
eq "TS.MGET in key order" "$(rc TS.MGET FILTER grp=all name=\(c,h\))" "s_c  1 1 s_h  1 1"
eq "TS.QUERYLABELS VALUES across shards" "$(rc TS.QUERYLABELS VALUES name FILTER grp=all)" "a b c d e f g h i j"
rc TS.ADD s_e 2 2 >/dev/null
eq "EXCLUDEEMPTY across shards" "$(rc TS.MRANGE 2 + EXCLUDEEMPTY FILTER grp=all)" "s_e  2 2"
eq "TS.MRANGE GROUPBY across shards" "$(rc TS.MRANGE - + FILTER grp=all GROUPBY grp REDUCE sum)" "grp=all  1 10 2 2"
eq "a refusal from the shards is the answer" "$(rc TS.MGET FILTER grp!=all)" "ERR TSDB: please provide at least one matcher"
case "$(rc TS.CREATERULE '{x}a' '{y}b' AGGREGATION avg 10)" in CROSSSLOT*) ok "a rule across shards is refused" ;;
    *) bad "crossslot" "expected CROSSSLOT" "got: $(rc TS.CREATERULE '{x}a' '{y}b' AGGREGATION avg 10)" ;; esac

echo "=== keyspace events ==="
CUR=$P
rc FLUSHALL >/dev/null
rc CONFIG SET notify-keyspace-events KEA >/dev/null
( timeout 3 redis-cli -p "$P" PSUBSCRIBE '__keyevent@0__:ts.*' > "$WORK/events.txt" 2>&1 & )
sleep 0.5
rc TS.CREATE ev >/dev/null
rc TS.ADD ev 1 1 >/dev/null
rc TS.INCRBY ev 1 TIMESTAMP 2 >/dev/null
rc TS.ALTER ev RETENTION 10 >/dev/null
rc TS.DEL ev 0 0 >/dev/null
sleep 1
EVS=$(grep -o 'ts\.[a-z]\+' "$WORK/events.txt" | tr '\n' ' ' | sed 's/ *$//')
eq "an event per command, of class d" "$EVS" "ts.create ts.add ts.incrby ts.alter ts.del"
rc CONFIG SET notify-keyspace-events '' >/dev/null

echo "=== TS.READ waits for samples ==="
rc TS.CREATE rd >/dev/null
( sleep 0.5; redis-cli -p "$P" TS.ADD rd 7 70 >/dev/null 2>&1 ) &
eq "a blocked TS.READ is woken by a sample" "$(rc TS.READ rd 0 BLOCK 3000 1)" "7 70"
eq "and one that times out answers what there is" "$(rc TS.READ rd 8 BLOCK 100 1)" ""

echo "=== a follower replays the leader ==="
"$BIN" create cache rt_l -p "$PL" -s >/dev/null 2>&1
wait_up "$PL" || bad "the leader comes up" "nothing on $PL"
"$BIN" create cache rt_f -p "$PF" --replicate "127.0.0.1:$PL" -s >/dev/null 2>&1
wait_up "$PF" || bad "the follower comes up" "nothing on $PF"
CUR=$PL
rc TS.CREATE rep LABELS a b >/dev/null
rc TS.ADD rep '*' 1 >/dev/null
rc TS.INCRBY rep 4 >/dev/null
rc TS.MADD rep 1 0 >/dev/null
rc TS.CREATE rep2 >/dev/null
rc TS.CREATERULE rep rep2 AGGREGATION sum 1 >/dev/null
rc TS.ADD rep '*' 2 >/dev/null
rc TS.DEL rep 0 0 >/dev/null
WANT=$(rc TS.RANGE rep - +)
CUR=$PF
GOT=""
for _ in $(seq 1 50); do GOT=$(rc TS.RANGE rep - +); [ "$GOT" = "$WANT" ] && break; sleep 0.2; done
eq "the follower holds the leader's samples, at the leader's timestamps" "$GOT" "$WANT"
eq "and its rule" "$(rc TS.INFO rep | grep -o 'rules rep2 1 SUM 0')" "rules rep2 1 SUM 0"
case "$(rc TS.ADD rep 5 5)" in READONLY*) ok "a follower refuses a TS write" ;;
    *) bad "readonly" "expected READONLY" "got: $(rc TS.ADD rep 5 5)" ;; esac

echo "=== a restart reads the series back ==="
CUR=$P
rc FLUSHALL >/dev/null
rc TS.CREATE keep RETENTION 1000 CHUNK_SIZE 64 UNCOMPRESSED DUPLICATE_POLICY sum IGNORE 5 0.5 LABELS l v >/dev/null
rc TS.MADD keep 1 1.5 keep 2 nan keep 3 -0 keep 4 1e300 keep 5 5 keep 6 6 >/dev/null
rc TS.CREATE keepz >/dev/null
rc TS.CREATE keepd >/dev/null
rc TS.CREATERULE keepz keepd AGGREGATION max 100 >/dev/null
for i in $(seq 1 300); do echo "TS.ADD keepz $i $((i % 17)).25"; done | redis-cli -p "$P" >/dev/null 2>&1
BEFORE_RANGE=$(rc TS.RANGE keepz - + AGGREGATION sum 50)
BEFORE_INFO=$(rc TS.INFO keep DEBUG)
CUR=$PS
for k in a b c d e f; do rc TS.ADD "{t}$k" 1 1 LABELS k "$k" >/dev/null; rc TS.ADD "$k" 2 2 LABELS grp x >/dev/null; done
"$BIN" stop rt_c >/dev/null 2>&1; "$BIN" stop rt_s >/dev/null 2>&1; sleep 1.5
"$BIN" start rt_c >/dev/null 2>&1; "$BIN" start rt_s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes back" "nothing on $P"
wait_up "$PS" || bad "the sharded cache comes back" "nothing on $PS"
CUR=$P
eq "a series survives a restart, chunks and settings with it" "$(rc TS.INFO keep DEBUG)" "$BEFORE_INFO"
eq "its samples, NaN and -0 among them" "$(rc TS.RANGE keep - +)" "1 1.5 2 NaN 3 -0 4 1E300 5 5 6 6"
eq "a compressed series reads back" "$(rc TS.RANGE keepz - + AGGREGATION sum 50)" "$BEFORE_RANGE"
rc TS.ADD keepz 1000 1 >/dev/null
eq "and its rule goes on with the bucket it had open" "$(rc TS.RANGE keepd 200 300)" "200 16.25 300 11.25"
CUR=$PS
eq "a sharded cache's series survive a restart" "$(rc TS.MGET FILTER grp=x)" "a  2 2 b  2 2 c  2 2 d  2 2 e  2 2 f  2 2"
eq "and its tagged ones" "$(rc TS.QUERYINDEX 'k=(a,f)')" "{t}a {t}f"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
