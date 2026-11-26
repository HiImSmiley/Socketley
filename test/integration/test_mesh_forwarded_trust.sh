#!/usr/bin/env bash
# Integration test: a mesh coordination believes X-Forwarded-For only from a process of this user (the entrance), root
# or the daemon's account, not from any local user who connects to its port on 127.0.0.1.
#
# The address the field names is the one refused attempts count against; ten of them bar it for five minutes. The test
# runs in a user namespace of two users (lib_userns_two.sh: uid 0 is this user, uid 1 another).
#
#   another      twelve refused requests of uid 1 in the name of 198.51.100.20 do not bar 198.51.100.20, nor this
#                machine's own clients on 127.0.0.1: they count against uid 1, who is then barred himself
#   this user    twelve of this user's in the name of 198.51.100.21 do, as the entrance's would
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -z "${SL_IN_USERNS:-}" ]; then
    echo "=== Integration: a mesh coordination believes X-Forwarded-For from its own user alone ==="
    command -v newuidmap >/dev/null 2>&1 && command -v setpriv >/dev/null 2>&1 && command -v curl >/dev/null 2>&1 || {
        echo "  SKIP: newuidmap, setpriv and curl are required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
    SL_IN_USERNS=1 BIN="$BIN" timeout 600 "$HERE/lib_userns_two.sh" bash "$0" "$@"
    rc=$?
    if [ "$rc" = 3 ] || [ "$rc" = 4 ]; then
        echo "  SKIP: this user has no subordinate ids to map a second user from"; echo "  Results: 0/0 passed (0 failed)"; exit 0
    fi
    exit "$rc"
fi

. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

daemon_isolate mesh_forwarded_trust
P=$((SL_PORT_BASE + 1663))
unset SOCKETLEY_CONFIG
trap '"$BIN" stop hc >/dev/null 2>&1; "$BIN" remove hc >/dev/null 2>&1; daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create mesh hc --mode control -p "$P" -s >/dev/null 2>&1 || { echo "  FATAL: no coordination"; exit 2; }
for _ in $(seq 100); do curl -s -o /dev/null "http://127.0.0.1:$P/.mesh/info" && break; sleep 0.1; done

# The status of a member's link that is none, asked in the name of <addr>: 404, or 429 once the address is barred.
ask() { curl -s -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $1" "http://127.0.0.1:$P/.mesh/wg/none"; }
other() { setpriv --reuid=1 --regid=1 --clear-groups bash -c "$(declare -f ask); P=$P; for _ in \$(seq 12); do ask $1; echo; done" | tail -1; }
mine() { local i; for i in $(seq 12); do ask "$1" >/dev/null; done; }

expect "another user is answered at all" "$(other 198.51.100.20 | cut -c1)" "4"
expect "the address another user named is not barred by his refusals" "$(ask 198.51.100.20)" "404"
expect "nor is 127.0.0.1, for this user's own clients" \
    "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/.mesh/wg/none")" "404"
expect "he is, himself" "$(other 198.51.100.22 | tail -c 4)" "429"
mine 198.51.100.21
expect "the address this user's process named is, as the entrance's clients are" "$(ask 198.51.100.21)" "429"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
