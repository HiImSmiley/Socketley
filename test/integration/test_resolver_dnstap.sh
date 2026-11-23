#!/usr/bin/env bash
# Integration test: --dnstap -- each client question and its answer as dnstap, to a file and to a collector's socket.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   file      a file holds START with the content type protobuf:dnstap.Dnstap, a CLIENT_QUERY (5) and a
#             CLIENT_RESPONSE (6) for each question (the client's address and port, UDP 1 or TCP 2, the question's
#             name, the identity), and STOP once the resolver stops
#   socket    a collector on a unix socket is taken through READY, ACCEPT, START and gets the frames; one started after
#             the resolver gets them once the writer reconnects; dnstap_frames counted
#
# Everything is asked of the lab of lib_lab_dns.sh: nothing goes to the internet.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }

echo "=== Integration: dnstap ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_dnstap
T="$SOCKETLEY_TMPD"
COL=""
cleanup() {
    [ -n "$COL" ] && kill "$COL" 2>/dev/null
    for r in tf ts $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in tf ts $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

# ── file ────────────────────────────────────────────────────────────────────
"$BIN" create dns tf -p 53 --bind 127.0.0.1 --recursion local --dnstap "$T/tap.fstrm" --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
# From a port of the test's choosing, so the frames' client port can be compared.
dig +tries=1 +time=5 -b 127.0.0.1#45353 @127.0.0.1 www.example.lab A +short >/dev/null 2>&1
dig +tries=1 +time=5 +tcp @127.0.0.1 mail.example.lab A +short >/dev/null 2>&1
sleep 1
"$BIN" stop tf >/dev/null 2>&1
sleep 0.5
out=$(python3 "$HERE/lib_dnstap.py" read "$T/tap.fstrm" 2>&1)
expect "START names dnstap's content type" "$(head -1 <<<"$out")" "content-type protobuf:dnstap.Dnstap"
expect "and STOP ends it" "$(tail -1 <<<"$out")" "stop"
has "a CLIENT_QUERY over UDP from the client, its address and port" "$out" "5 1 1 127.0.0.1:45353 "
has "its CLIENT_RESPONSE to the same address and port" "$out" "6 1 1 127.0.0.1:45353 "
has "for the question's name" "$(grep '^5 1 1 ' <<<"$out")" "www.example.lab. 1 0 tf"
has "its CLIENT_RESPONSE, with the question and the answer" "$(grep '^6 1 1 ' <<<"$out")" "www.example.lab. 1 1 tf"
has "the TCP one as TCP" "$(grep '^6 1 2 ' <<<"$out")" "mail.example.lab."
expect "two questions, two answers" "$(grep -c '^[56] ' <<<"$out")" "4"

# ── socket, the collector after the resolver ────────────────────────────────
"$BIN" create dns ts -p 5340 --bind 127.0.0.1 --recursion local --dnstap "unix:$T/tap.sock" --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 5340
python3 "$HERE/lib_dnstap.py" collect "$T/tap.sock" "$T/col.log" >/dev/null 2>&1 &
COL=$!
for _ in $(seq 1 50); do [ -e "$T/col.log.ready" ] && break; sleep 0.1; done
# The writer tries again every two seconds; questions asked meanwhile may be dropped, the later ones arrive.
for i in $(seq 1 8); do dig +tries=1 +time=5 @127.0.0.1 -p 5340 "n$i.many.example.lab" A +short >/dev/null 2>&1; sleep 0.5; done
sleep 1
log=$(cat "$T/col.log" 2>/dev/null)
has "the collector got frames once the writer reconnected" "$log" "many.example.lab. 1 1 ts"
has "a question among them" "$log" "5 1 1 127.0.0.1:"
n=$("$BIN" stats ts 2>/dev/null | awk -F: '$1=="dnstap_frames"{s+=$2} END{print s+0}')
if [ "$n" -ge 2 ]; then ok "dnstap_frames counted ($n)"; else bad "dnstap_frames counted" "$n"; fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
