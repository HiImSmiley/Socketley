#!/usr/bin/env bash
# Integration test: where --smb listens and how it is changed (audit S1, S2). A bare port listens on every address of
# IPv4 and of IPv6 as the other listeners do since 8e6a82eea, --bind narrows it, "[::1]:port" names an IPv6 address,
# and `edit --smb` changes a stopped runtime's port (refused while it runs, with the --restart that does it).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * --smb on IPv4 alone: no [::] listener, ::1 refused (before the fix)
#   * "[::1]:port" refused by the flag parser (before the fix)
#   * --bind ignored by a bare --smb port
#   * `edit --smb` answered "cannot be changed with `edit`" (before the fix),
#     or taken while the runtime runs and its listener never moved
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, its addresses and edit ==="
[ -e /proc/net/if_inet6 ] || { echo "  SKIP: no IPv6"; exit 0; }
daemon_isolate smblisten
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932)); PS2=$((SL_PORT_BASE + 1933)); P3=$((SL_PORT_BASE + 1934))
PS3=$((SL_PORT_BASE + 1935))
printf '[ann]\n%s\n' "$KA:$SA" > "$T/creds"
listening() { ss -ltnH "sport = :$1" 2>/dev/null | awk '{ print $4 }' | sed 's/:[0-9]*$//' | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//'; }
await() { for _ in $(seq 1 100); do [ -n "$(listening "$1")" ] && return; sleep 0.1; done; }
# NEGOTIATE's answer from host:port, or how the connection went.
negotiates() {
    python3 - "$1" "$2" <<'PYTHON'
import socket, struct, sys
host, port = sys.argv[1], int(sys.argv[2])
try:
    s = socket.create_connection((host, port), timeout=5)
    body = struct.pack("<HHHHI16sQ", 36, 1, 1, 0, 0, b"G" * 16, 0) + struct.pack("<H", 0x0210)
    raw = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, b"\0" * 16) + body
    s.sendall(struct.pack(">I", len(raw)) + raw)
    print("answered" if len(s.recv(4)) == 4 else "closed")
except ConnectionRefusedError:
    print("refused")
except OSError as e:
    print("error")
PYTHON
}

"$BIN" create storage lst -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "$PS" -s >/dev/null 2>&1
await "$PS"
check "a bare --smb port listens on IPv4 and IPv6" "$(listening "$PS")" "0.0.0.0 [::]"
check "and answers over ::1" "$(negotiates ::1 "$PS")" answered
check "and over 127.0.0.1" "$(negotiates 127.0.0.1 "$PS")" answered

out=$("$BIN" edit lst --smb "$PS2" 2>&1); rc=$?
check "edit --smb while it runs is refused" "$rc $(echo "$out" | grep -c -- '--restart')" "1 1"
"$BIN" stop lst >/dev/null 2>&1
out=$("$BIN" edit lst --smb "[::1]:$PS2" 2>&1); rc=$?
check "edit --smb on a stopped runtime is taken" "$rc:$out" "0:"
"$BIN" start lst >/dev/null 2>&1
await "$PS2"
check "it listens where the edit said, on ::1 alone" "$(listening "$PS2")" "[::1]"
check "answers there" "$(negotiates ::1 "$PS2")" answered
check "not on IPv4" "$(negotiates 127.0.0.1 "$PS2")" refused
check "and the old port is let go" "$(listening "$PS")" ""
check "show has the new value" "$("$BIN" show lst 2>/dev/null | grep -o "\"smb\": *\"[^\"]*\"" | sed 's/.*"\([^"]*\)"$/\1/')" "[::1]:$PS2"

"$BIN" create storage lst2 -p "$P3" --bind 127.0.0.1 --dir "$T/d2" --credentials "$T/creds" --smb "$PS3" -s >/dev/null 2>&1
await "$PS3"
check "with --bind, a bare --smb port listens on that address alone" "$(listening "$PS3")" 127.0.0.1
out=$("$BIN" create storage lst3 -p "$((P3 + 10))" --dir "$T/d3" --smb "[nope]:445" 2>&1)
check "a bracketed name that is no IPv6 address is refused" "$(echo "$out" | grep -c 'fd00::10')" 1
drive_done
