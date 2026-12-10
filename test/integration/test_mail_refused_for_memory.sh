#!/usr/bin/env bash
# suite: isolated -- its own daemon in a systemd scope of its own, its own socket, state directory and port window
# A mail runtime whose cgroup is under memory pressure turns new connections away, and says that it is short of memory,
# not that there are too many connections: an admin told "too many connections from 127.0.0.1" looks for a limit no
# flag set (test_mail_search_large in the shared slice, 2026-12-10).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a refusal for memory pressure worded as one for connections, from one address or in all
#   * the pressure not read off the runtime's own cgroup, so a runtime under it takes every connection
#   * a runtime that keeps refusing once the pressure is gone
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
if ! command -v systemd-run >/dev/null || ! systemd-run --user --scope -q -p Delegate=yes true 2>/dev/null; then
    echo "  SKIP: no systemd user manager that delegates a scope (systemd-run --user --scope -p Delegate=yes)"
    exit 0
fi

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

T=$(mktemp -d "${TMPDIR:-/tmp}/socketley-mailmem-XXXXXX")
SOCK=$T/d.sock
P=$((SL_PORT_BASE + 1990))
SCOPE=sl-mailmem-$$.scope
DPID=""; HOG=""
sl() { HOME=$T/home SOCKETLEY_SOCKET=$SOCK "$BIN" "$@"; }
cleanup() {
    [ -n "$HOG" ] && kill -9 "$HOG" 2>/dev/null
    [ -n "$DPID" ] && kill -9 "$DPID" 2>/dev/null
    daemon_sweep "$SOCK"
    systemctl --user stop "$SCOPE" 2>/dev/null
    rm -rf "$T"
}
trap cleanup EXIT
mkdir -p "$T/home"

echo "=== Integration: a mail runtime short of memory says so ==="

HOME=$T/home SOCKETLEY_SOCKET=$SOCK systemd-run --user --scope -q -p Delegate=yes --unit="$SCOPE" "$BIN" daemon > "$T/d.log" 2>&1 &
DPID=$!
disown "$DPID"
for _ in $(seq 1 100); do grep -q "daemon started" "$T/d.log" && break; sleep 0.1; done
if ! grep -q "cgroups: each runtime runs in a cgroup of its own" "$T/d.log"; then
    echo "  SKIP: the scope gave the daemon no controllers for its runtimes: $(grep 'cgroups:' "$T/d.log")"
    exit 0
fi
ROOT=/sys/fs/cgroup$(cut -d: -f3 < /proc/$DPID/cgroup | sed 's|/daemon$||')

sl create mail m -p "$P" --mail-domain example.test -s >/dev/null 2>&1
# A process mover outside the test can empty the scope as systemd makes it, and systemd then removes it.
if [ ! -d "$ROOT" ]; then
    echo "  SKIP: the daemon's scope was removed under it: $(cut -d: -f3 < /proc/$DPID/cgroup 2>/dev/null)"
    exit 0
fi
ready_tcp 127.0.0.1 "$P" || { bad "the runtime listens" "$(tail -3 "$T/d.log")"; exit 1; }
CG=$ROOT/rt-m
[ -f "$CG/memory.pressure" ] || { bad "the runtime has a cgroup of its own" "no $CG/memory.pressure"; exit 1; }

# The greeting a new SMTP connection gets, or its refusal.
greet() { python3 - "$P" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
print(s.recv(512).decode(errors="replace").strip())
PY
}
some_avg10() { sed -n 's/^some avg10=\([0-9.]*\).*/\1/p' "$CG/memory.pressure"; }

first=$(greet)
case "$first" in 220*) ok "a runtime with memory to spare greets";; *) bad "a runtime with memory to spare greets" "$first";; esac

# A process in the runtime's cgroup that keeps asking for memory far past memory.high stalls in reclaim, which is the
# pressure the kernel reports for the cgroup.
echo $(( $(cat "$CG/memory.current") + (8 << 20) )) > "$CG/memory.high"
python3 -c '
while True:
    b = b"\x01" * (256 << 20)
    del b
' &
HOG=$!
echo "$HOG" > "$CG/cgroup.procs" || { bad "the hog joins the runtime's cgroup" "-"; exit 1; }

said=""
for _ in $(seq 1 60); do
    said=$(greet 2>&1)
    case "$said" in 220*) sleep 0.5;; *) break;; esac
done
echo "  memory.pressure some avg10=$(some_avg10), the refusal: $said"
case "$said" in
    "421 4.3.0 "*" out of memory, try again later") ok "under memory pressure the refusal says the runtime is out of memory";;
    *) bad "under memory pressure the refusal says the runtime is out of memory" "$said";;
esac
case "$said" in *"too many connections"*) bad "the refusal names no connection limit" "$said";; *) ok "the refusal names no connection limit";; esac

kill -9 "$HOG" 2>/dev/null; wait "$HOG" 2>/dev/null; HOG=""
echo max > "$CG/memory.high"
# PSI's ten-second average falls below the gate's tenth in about twenty seconds once nothing stalls.
again=""
for _ in $(seq 1 90); do
    again=$(greet 2>&1)
    case "$again" in 220*) break;; *) sleep 0.5;; esac
done
case "$again" in 220*) ok "once the pressure is gone the runtime greets again";; *) bad "once the pressure is gone the runtime greets again" "$again (avg10=$(some_avg10))";; esac

echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
