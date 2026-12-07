#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and state directory
# Integration test: no command holds the daemon for the length of an index's task or of a topic (audit full-4d 1).
#
# The daemon answers a command on its one thread, and a command that waits on a worker holds every other command, the
# health tick and the Raft tick with it. `search-repartition` waited up to an hour for its task, `stream … replay` and
# `dlq` copied or read a whole topic record by record, and `consume --count` read whatever count it was given.
#
#   task       search-drop, -repair and -repartition answer their task's number at once; `search-task` says how it stands
#   cli        the CLI asks after the task, so the commands end as they did: silent when done, the error when it failed
#   rounds     one `replay`, `dlq` or `consume` answers at most 2000 records and says where it stopped
#   whole      the CLI asks again from there: every record is copied, listed and printed, none twice
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '${2:0:300}', want '$3'${4:+; $4}"; fi; }

echo "=== Integration: a command answers in a round, whatever the task or the topic ==="
daemon_isolate stays
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1720))
trap daemon_stop EXIT
daemon_start "$BIN"

# One command as the control socket takes it, its exit code and its answer as they come: what a script, the dashboard
# or anyone at the socket sends, with no CLI asking again.
raw() {
    python3 - "$SOCKETLEY_SOCKET" "$1" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode() + b"\n")
got = b""
while not got[1:].endswith(b"\0"):
    part = s.recv(65536)
    if not part:
        break
    got += part
sys.stdout.write("rc=%d\n" % got[0]); sys.stdout.flush()
sys.stdout.buffer.write(got[1:].rstrip(b"\0"))
PY
}

# ─── search: a task is started, not waited for ──────────────────────────────
printf 'admin masterKey0123456789 admin\n' > "$T/keys"
"$BIN" create search find -p "$P" --keys "$T/keys" --dir "$T/idx" -s >/dev/null 2>&1 || bad "a search runtime is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$P/health" && break; sleep 0.1; done
api() { curl -s -H 'Authorization: Bearer masterKey0123456789' -H 'Content-Type: application/json' "$@"; }
python3 -c 'import json; print(json.dumps([{"id": i, "title": "film %d wonder" % i} for i in range(400)]))' > "$T/docs.json"
api -X POST "http://127.0.0.1:$P/indexes/movies/documents" -d @"$T/docs.json" >/dev/null
for _ in $(seq 1 200); do
    [ "$(api "http://127.0.0.1:$P/tasks?statuses=enqueued,processing" | python3 -c 'import json,sys; print(json.load(sys.stdin)["total"])')" = 0 ] && break
    sleep 0.1
done
out=$(raw "search-repartition find movies 2")
expect "search-repartition answers its task's number" "$(printf '%s\n' "$out" | sed -n '1p;2s/[0-9][0-9]*/N/p' | tr '\n' ' ')" "rc=0 task N "
task=$(printf '%s' "$out" | sed -n '2s/task //p')
for _ in $(seq 1 100); do st=$("$BIN" search-task find "$task" 2>&1); [ "$st" = running ] || break; sleep 0.1; done
expect "search-task says when it is done" "$st" "done"
expect "a task that is not is said, exit 1" "$("$BIN" search-task find 99999999 >/dev/null 2>&1; echo $?)" "1"
expect "search-repair answers a task as well" "$(raw "search-repair find movies" | sed -n '2s/[0-9][0-9]*/N/p')" "task N"
out=$("$BIN" find repartition movies 3 2>&1); rc=$?
expect "the CLI waits for the task: silent, exit 0, every document found" "$out $rc $("$BIN" search find movies wonder --limit 1 | tail -1)" " 0 400 in all"
out=$("$BIN" search-repartition find nosuch 2 2>&1); rc=$?
expect "an index that is not is said at once" "$rc" "1"
out=$("$BIN" search-drop find movies 2>&1); rc=$?
expect "search-drop waits as before: the index is gone" "$out $rc $("$BIN" search find movies wonder 2>&1)" " 0 Index \`movies\` not found."

# ─── stream: a round a command ──────────────────────────────────────────────
"$BIN" create stream q -p $((P+10)) --anonymous --dir "$T/q" -s >/dev/null 2>&1 || bad "a stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for n in t t2 t3 x.dlq; do "$BIN" q topic create "$n" --partitions 1 >/dev/null 2>&1; done
seq 1 4500 | sed 's/^/rec-/' | "$BIN" q produce t >"$T/produce.out" 2>&1; prc=$?
seq 1 2500 | sed 's/^/dead-/' | "$BIN" q produce x.dlq >/dev/null 2>&1
expect "4500 records are in the topic" "$("$BIN" q consume t --count 6000 | wc -l | tr -d ' ')" "4500" \
    "the produce: rc $prc, $(head -c 300 "$T/produce.out")"

out=$(raw "stream q replay t --from earliest --into t2")
expect "one replay copies a round, and says where it stopped" \
    "$(printf '%s' "$out" | sed -n 2p) $(printf '%s' "$out" | sed -n 3p | tr -d '\036')" "copied 2000 records into t2 0:2000"
out=$(raw "stream q replay t --from earliest --into t2 --resume 0:2000")
expect "the next goes on from there" "$(printf '%s' "$out" | sed -n 2p) $(printf '%s' "$out" | sed -n 3p | tr -d '\036')" "copied 2000 records into t2 0:4000"
out=$(raw "stream q replay t --from earliest --into t2 --resume 0:4000")
expect "and the last copies the rest and names no place" "$(printf '%s\n' "$out" | sed -n '2,$p' | tr '\n' '|')" "copied 500 records into t2|"
out=$("$BIN" q replay t --from earliest --into t3 2>&1); rc=$?
expect "the CLI's replay copies the whole topic and says so once" "$out $rc" "copied 4500 records into t3 0"
"$BIN" q consume t3 --count 6000 > "$T/t3.out" 2>&1
expect "every record once, in order" "$(wc -l < "$T/t3.out" | tr -d ' ') $(sort -u "$T/t3.out" | wc -l | tr -d ' ') $(head -1 "$T/t3.out") $(tail -1 "$T/t3.out")" "4500 4500 rec-1 rec-4500"
expect "the older form asks in rounds too" "$("$BIN" stream q replay t --from earliest --to 3000 --into t3 2>&1)" "copied 3000 records into t3"

out=$(raw "stream q consume t --count 4000000000")
expect "one consume answers a round, whatever --count says" "$(printf '%s' "$out" | sed -n '2,$p' | grep -c '^rec-')" "2000"
out=$(raw "stream q dlq x list")
expect "one dlq list answers a round and says where it stopped" \
    "$(printf '%s' "$out" | grep -c 'dead-') $(printf '%s' "$out" | tail -1 | tr -d '\036')" "2000 0:2000"
expect "the CLI lists every dead letter" "$("$BIN" q dlq x list 2>&1 | grep -c 'dead-')" "2500"

# And the daemon answers another command while a replay runs: the longest `ls` beside it, said for the reader.
"$BIN" q topic create t4 --partitions 1 >/dev/null 2>&1
( "$BIN" q replay t --from earliest --into t4 >/dev/null 2>&1 ) & copy=$!
worst=0
while kill -0 "$copy" 2>/dev/null; do
    a=$(date +%s%N); "$BIN" ls >/dev/null 2>&1; b=$(date +%s%N)
    [ $(( (b - a) / 1000000 )) -gt "$worst" ] && worst=$(( (b - a) / 1000000 ))
done
wait "$copy"
echo "  the longest ls beside a replay of 4500 records: ${worst} ms"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
