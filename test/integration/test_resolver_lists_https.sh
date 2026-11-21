#!/usr/bin/env bash
# Integration test: --blocklist and --allowlist take a list over https:// or from a file, never over http://, at
# create and at edit alike.
#
# A list fetched in the clear is anyone's on the path to rewrite, and an allow rule wins over every block, so one line
# (@@||com^) would unblock everything.
#
#   create     a list over http:// is refused, saying why; one over https:// and a file are taken
#   edit       an edit to an http:// list is refused, and the runtime keeps the lists it had
#   allow      --allowlist the same
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

daemon_isolate resolver_lists_https
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1760))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
trap 'for r in rh rs ra; do "$BIN" remove $r >/dev/null 2>&1; done; daemon_stop' EXIT

echo "=== Integration: lists come over https:// or from a file ==="
daemon_start "$BIN"
printf '||ads.example.lab^\n' > "$T/ads.txt"

out=$("$BIN" create dns rh -p "$P" --bind 127.0.0.1 --recursion local --blocklist "$T/ads.txt,http://lists.example/ads.txt" 2>&1)
expect "create with a list over http:// fails" "$?" 1
has "saying why" "$out" "not http://"
expect "and makes no runtime" "$("$BIN" show rh >/dev/null 2>&1; echo $?)" 1

out=$("$BIN" create dns rs -p "$P" --bind 127.0.0.1 --recursion local --blocklist "$T/ads.txt,https://lists.example/ads.txt" 2>&1)
expect "create with a list over https:// and a file is taken" "$?" 0
out=$("$BIN" edit rs --blocklist "http://lists.example/ads.txt" 2>&1)
expect "an edit to a list over http:// fails" "$?" 1
has "saying why" "$out" "not http://"
has "and the runtime keeps the lists it had" "$("$BIN" show rs 2>&1)" "https://lists.example/ads.txt"

out=$("$BIN" create dns ra -p "$((P+1))" --bind 127.0.0.1 --recursion local --allowlist "http://lists.example/ok.txt" 2>&1)
expect "--allowlist over http:// is refused as well" "$?" 1

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
