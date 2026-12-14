#!/usr/bin/env bash
# Integration test: OBJECT ENCODING as Redis 8.12 reports it, the forms a key only leaves upwards included
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   A string made raw by APPEND, SETRANGE or SETBIT; a set that once held a string staying a listpack and one that
#   outgrew its listpack staying a hashtable; a hash that outgrew its listpack by count or by a value's length staying a
#   hashtable until DEBUG RELOAD re-picks it; a list that outgrew list-max-listpack-size staying a quicklist until it is
#   back at half; and the CONFIG SET limits that decide all of them, on one shard and on --shards 4.
#
#   Each shrink comes with no OBJECT ENCODING between it and the growing before it, so a form learned only when asked
#   fails here.  The golden answers were taken from redis-server 8.12.2 with redis-cli, line by line.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8enc

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: OBJECT ENCODING as Redis 8.12 reports it ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2560))
PS=$((SL_PORT_BASE + 2566))
up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" ping 2>/dev/null | grep -q PONG && return 0; sleep 0.1; done; return 1; }
sharded_up() {
    local i
    for i in $(seq 1 80); do
        [ "$(ss -ltn 2>/dev/null | awk -v a=$(($1+1)) -v d=$(($1+4)) -F: '{n=$NF+0; if(n>=a&&n<=d) c++} END{print c+0}')" -ge 4 ] && break
        sleep 0.2
    done
    up "$1"
}

# Each line: a command, a tab, Redis 8.12.2's reply with its lines joined by '|'.
GOLD=$(cat <<'G'
SET s 123	OK
OBJECT ENCODING s	int
APPEND s 4	4
OBJECT ENCODING s	raw
SETRANGE s 0 9	4
OBJECT ENCODING s	raw
INCR s	9235
OBJECT ENCODING s	int
SET s aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa	OK
OBJECT ENCODING s	raw
SETBIT b 3 1	0
OBJECT ENCODING b	raw
SADD si 1 2 3	3
SADD si x	1
SREM si x	1
OBJECT ENCODING si	listpack
SADD sn 1 2 3	3
OBJECT ENCODING sn	intset
CONFIG SET set-max-listpack-entries 2	OK
SADD sk a b c	3
SREM sk c	1
OBJECT ENCODING sk	hashtable
CONFIG SET set-max-listpack-entries 128	OK
CONFIG SET hash-max-listpack-entries 2	OK
HSET h a 1 b 2 c 3	3
HDEL h c	1
OBJECT ENCODING h	hashtable
DEBUG RELOAD	OK
OBJECT ENCODING h	listpack
CONFIG SET hash-max-listpack-entries 512	OK
CONFIG SET hash-max-listpack-value 8	OK
HSET hv f 123456789	1
HSET hv f 1	0
OBJECT ENCODING hv	hashtable
CONFIG SET hash-max-listpack-value 64	OK
CONFIG SET list-max-listpack-size 4	OK
RPUSH l a b c d e	5
RPOP l	e
OBJECT ENCODING l	quicklist
RPOP l	d
RPOP l	c
OBJECT ENCODING l	listpack
RPUSH l x y	4
OBJECT ENCODING l	listpack
CONFIG SET list-max-listpack-size -2	OK
G
)

# The golden lines in order against <port>, each reply compared with Redis's.
run_gold() {
    local port=$1 tag=$2 cmd want got
    redis-cli -p "$port" flushall >/dev/null
    while IFS=$'\t' read -r cmd want; do
        # shellcheck disable=SC2086
        got=$(redis-cli -p "$port" $cmd 2>&1 | paste -sd'|')
        eq "$tag: $cmd" "$got" "$want"
    done <<< "$GOLD"
}

"$BIN" create cache r8enc -p "$P" --resp --persistent "$WORK/c.rdb" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" || { echo "  FAIL: the cache never answered"; exit 1; }
echo "--- 1. one shard ---"
run_gold "$P" one

echo "--- 2. --shards 4 ---"
"$BIN" create cache r8encs -p "$PS" --resp --shards 4 --persistent "$WORK/s.rdb" -s >/dev/null 2>&1 || bad "create sharded" "$(tail -3 "$SOCKETLEY_DLOG")"
sharded_up "$PS" || bad "sharded" "never answered"
run_gold "$PS" shards

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
