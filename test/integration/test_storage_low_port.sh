#!/usr/bin/env bash
# Integration test: a storage listener refused a port below 1024 says why (share_P76 §13 "Meldung bei Port < 1024
# ohne Recht wie dns_instance.cpp"). The kernel keeps those ports for root and CAP_NET_BIND_SERVICE, and a start that
# only said "Permission denied" left an operator who asked for --smb 445 guessing.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the S3 port (-p) refused without the note (before the fix: "could not be bound: Permission denied" alone)
#   * --smb, --nfs, --sftp or --ftp losing the note they have
#   * a refused listener taken for a started runtime
#
# Run as a user that is not root, on a host that keeps ports below 1024 (net.ipv4.ip_unprivileged_port_start 1024);
# skipped otherwise, since there nothing is refused.
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage, a port below 1024 refused says why ==="
LOW=1001
start=$(cat /proc/sys/net/ipv4/ip_unprivileged_port_start 2>/dev/null || echo 1024)
if [ "$(id -u)" = 0 ] || [ "$start" -le "$LOW" ]; then
    echo "  SKIP: root, or ports from $start are open to every user, so nothing below 1024 is refused"
    echo "  0 passed, 0 failed"
    exit 0
fi
daemon_isolate stglowport
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
printf '[ann]\n%s\n' "$KA:$SA" > "$T/creds"
note="needs root or CAP_NET_BIND_SERVICE"

# refused NAME WHAT FLAG... : the runtime made with FLAG... is not started, and the log names WHAT and the note.
refused() {
    local name=$1 what=$2; shift 2
    local from rc
    from=$(( $(wc -l < "$SOCKETLEY_DLOG") + 1 ))
    "$BIN" create storage "$name" --dir "$T/$name" --credentials "$T/creds" "$@" -s >/dev/null 2>&1; rc=$?
    [ "$rc" != 0 ] && rc=refused || rc=started
    check "$what on $LOW: the start is refused" "$rc" refused
    for _ in $(seq 1 30); do tail -n +"$from" "$SOCKETLEY_DLOG" | grep -q -- "$note" && break; sleep 0.1; done
    check "$what on $LOW: the log says it needs root or CAP_NET_BIND_SERVICE" \
          "$(tail -n +"$from" "$SOCKETLEY_DLOG" | grep -F -- "$what" | grep -cF -- "$note" | sed 's/^[1-9][0-9]*$/1/')" 1
    "$BIN" remove "$name" >/dev/null 2>&1
}

refused lowp "port $LOW" -p "$LOW"
refused lows "--smb $LOW" -p $((SL_PORT_BASE + 1961)) --smb "$LOW"
refused lown "--nfs $LOW" -p $((SL_PORT_BASE + 1962)) --nfs "$LOW"
refused lowf "--sftp $LOW" -p $((SL_PORT_BASE + 1963)) --sftp "$LOW"
refused lowt "--ftp $LOW" -p $((SL_PORT_BASE + 1964)) --ftp "$LOW"

# A port above 1024 that is taken says nothing of root: the note is for the ports the kernel keeps.
P=$((SL_PORT_BASE + 1965))
python3 -c "import socket,time,sys; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', $P)); s.listen(); sys.stdout.write('up\n'); sys.stdout.flush(); time.sleep(60)" > "$T/hold.out" &
hold=$!
for _ in $(seq 1 50); do grep -q up "$T/hold.out" 2>/dev/null && break; sleep 0.1; done
from=$(( $(wc -l < "$SOCKETLEY_DLOG") + 1 ))
"$BIN" create storage taken --dir "$T/taken" --credentials "$T/creds" -p "$P" -s >/dev/null 2>&1
sleep 0.5
check "a taken port above 1024 is said without the note" \
      "$(tail -n +"$from" "$SOCKETLEY_DLOG" | grep -F "port $P" | grep -c "could not be bound") $(tail -n +"$from" "$SOCKETLEY_DLOG" | grep -cF -- "$note")" "1 0"
kill "$hold" 2>/dev/null; wait "$hold" 2>/dev/null
"$BIN" remove taken >/dev/null 2>&1

drive_done
