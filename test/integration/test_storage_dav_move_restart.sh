#!/usr/bin/env bash
# Integration test: what WebDAV MOVE renamed in the store is where it was moved to after a restart whose shards let go
# one by one (SOCKETLEY_STORAGE_STOP_HOLD_MS holds shard k's stop (k+1) times as long), as a loaded box's do: a file
# onto a free name, onto a taken one (Overwrite: F refused first), and a folder.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a moved file that no shard serves after the restart (search_P72's find on dev 5eada1e6c: renamed.txt NoSuchKey
#     on every shard once the old workers ended 0.66-1.25 s apart)
#   * a file moved onto a taken name that comes back as the one it replaced, or under its old name too
#   * a folder's keys lost or doubled by the restart
#   * any of it only after a second restart, or a kill -9 of every worker
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
export BIN
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
exec 2>&1

echo "=== Integration: storage WebDAV MOVE, then a restart whose shards end one by one ==="
daemon_isolate stgdavmr
D="$SOCKETLEY_TMPD"
SOCK="$D/mr.sock"
cleanup() {
    "$BIN" stop mr >/dev/null 2>&1 || true
    sleep 0.3
    "$BIN" remove mr >/dev/null 2>&1 || true
    daemon_stop
}
trap cleanup EXIT
SOCKETLEY_STORAGE_STOP_HOLD_MS=${HOLD_MS:-300} daemon_start "$BIN"
"$BIN" create storage mr --listen "unix:$SOCK" --dir "$D/objects" --anonymous --shards 4 -s >/dev/null 2>&1 ||
    { echo "  FAIL [create]: the runtime was not created"; exit 1; }

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
same() { [ "$2" = "$3" ] && ok || bad "$1" "got '$2', want '$3'"; }
up() { for _ in $(seq 1 200); do [ "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$1" http://x/)" = 200 ] && return 0; sleep 0.05; done; return 1; }
all_up() { local i; for i in 0 1 2 3; do up "$D/mr#$i.sock" || return 1; done; }
C() { local n=$1; shift; curl -s --unix-socket "$D/mr#$n.sock" "$@"; }
code() { local n=$1; shift; curl -s -o /dev/null -w '%{http_code}' --unix-socket "$D/mr#$n.sock" "$@"; }
mv_() { local n=$1 from=$2 to=$3; shift 3; code "$n" -X MOVE -H "Destination: http://x/~dav/bkt/$to" "$@" "http://x/~dav/bkt/$from"; }
all_up || { echo "  FAIL [the shards come up]: no answer"; exit 1; }

same "a bucket is made" "$(code 0 -X PUT http://x/bkt)" 200
for i in $(seq 0 39); do
    printf 'file %d\n' "$i" | curl -s -o /dev/null --unix-socket "$D/mr#$((i % 4)).sock" -X PUT --data-binary @- "http://x/bkt/src/f$i.txt"
done
same "a folder MOVE" "$(mv_ 1 src/ dst/)" 201
same "a file onto a free name" "$(mv_ 0 dst/f1.txt renamed.txt)" 201
same "onto a taken one with Overwrite: F" "$(mv_ 1 dst/f2.txt renamed.txt -H 'Overwrite: F')" 412
# A Destination replaced is 204 (RFC 4918 9.9.4), one made 201.
same "and without" "$(mv_ 2 dst/f2.txt renamed.txt)" 204
same "a second file onto a taken name" "$(mv_ 3 dst/f3.txt other.txt)" 201
same "and a third onto that one" "$(mv_ 0 dst/f4.txt other.txt)" 204

# Every shard answers the same of every name, before and after each restart.
look() {
    local n out=""
    for n in 0 1 2 3; do
        out+="$n:$(C $n http://x/bkt/renamed.txt)|$(C $n http://x/bkt/other.txt)|$(code $n http://x/bkt/dst/f2.txt)$(code $n http://x/bkt/dst/f4.txt)$(code $n http://x/bkt/dst/f1.txt)|"
        out+="$(C $n "http://x/bkt?list-type=2&prefix=dst/" | grep -o '<Key>' | wc -l) "
    done
    echo "$out"
}
want="0:file 2|file 4|404404404|36 1:file 2|file 4|404404404|36 2:file 2|file 4|404404404|36 3:file 2|file 4|404404404|36 "
same "every shard serves the moved names" "$(look)" "$want"

for round in stop-start restart kill; do
    case $round in
        stop-start) "$BIN" stop mr >/dev/null 2>&1; sleep 0.5; "$BIN" start mr >/dev/null 2>&1 ;;
        restart) "$BIN" restart mr >/dev/null 2>&1 ;;
        kill)
            for i in 0 1 2 3; do
                p=$(ss -lxpn 2>/dev/null | grep -F "$D/mr#$i.sock " | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)
                [ -n "$p" ] && kill -9 "$p"
            done
            sleep 0.5; "$BIN" start mr >/dev/null 2>&1 ;;
    esac
    all_up || { bad "$round: the shards come up" "no answer"; continue; }
    same "after $round, every shard serves them where they were moved to" "$(look)" "$want"
done

echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq 11 ]
