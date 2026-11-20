#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a client's first dial asks its target's name of the loop's resolver, waited for within a
# deadline, and a resolver that does not answer costs the start that deadline and not its own retries.
#
# What it would catch: lookup_now() called getaddrinfo on the loop's thread, which asked the system's resolver and
# not the one the client's reconnects ask (daemon.resolver's mailbox, or SOCKETLEY_RESOLV_CONF): a name only that one
# knew failed the start.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_ready.sh"
exec 2>&1

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a client's first dial to a name ==="
daemon_isolate clname
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1958)); NS=$((P + 1))
PIDS=()
trap 'for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; for r in tgt c; do "$BIN" stop $r >/dev/null 2>&1; "$BIN" remove $r >/dev/null 2>&1; done; daemon_stop' EXIT

# target.test is known to this nameserver alone, which takes 300 ms to say so.
python3 "$HERE/lib_fake_dns.py" "$NS" 300 normal target.test=127.0.0.1 >/dev/null 2>&1 &
PIDS+=($!)
for _ in $(seq 1 100); do ss -Hlun "sport = :$NS" | grep -q . && break; sleep 0.05; done
printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1 port:%s\n' "$NS" > "$T/resolv.conf"
export SOCKETLEY_RESOLV_CONF="$T/resolv.conf"
unset SOCKETLEY_CONFIG
daemon_start "$BIN"

conns() { "$BIN" stats "$1" 2>/dev/null | grep -m1 '^connections:' | cut -d: -f2 | tr -d ' '; }
"$BIN" create server tgt -p "$P" -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "the target listens" "$(tail -3 "$SOCKETLEY_DLOG")"
if "$BIN" create client c -t "target.test:$P" -s >/dev/null 2>&1; then ok "a client of a name only the loop's resolver knows starts"
else bad "a client of a name only the loop's resolver knows starts" "$(tail -3 "$SOCKETLEY_DLOG")"; fi
n=0
for _ in $(seq 1 20); do n=$(conns tgt); [ "${n:-0}" -ge 1 ] && break; sleep 0.05; done
if [ "${n:-0}" -ge 1 ]; then ok "and its first dial reaches the target"; else bad "and its first dial reaches the target" "connections ${n:-none}"; fi

echo
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
