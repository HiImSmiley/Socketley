#!/usr/bin/env bash
# Integration test: a resolver's DoH mailbox takes questions from a process of this daemon's user alone, by the
# credentials the kernel keeps for the connection.
#
# The entrance hands a DoH question to the resolver's mailbox (doh-<shard>.sock, a SOCK_SEQPACKET listener) naming the
# client it came from, which the resolver then answers as that client: another user who could reach the socket could
# name any client, and with it another group's views and rules. The test opens the mailbox's directories and socket to
# everyone, so that nothing but the credentials stands in the way, and asks the same question, naming 127.0.0.1, as
# this user and as another (lib_userns_two.sh: uid 0 is this user, uid 1 another). The entrance's own end is a
# connection it made, which no other process can send into.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -z "${SL_IN_USERNS:-}" ]; then
    echo "=== Integration: the DoH mailbox takes questions from this user alone ==="
    for c in newuidmap setpriv python3; do
        command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
    done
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

daemon_isolate doh_direct_foreign
P=$((SL_PORT_BASE + 1991)) DOH=$((SL_PORT_BASE + 1992))
unset SOCKETLEY_CONFIG
export SOCKETLEY_DNS_TRUST_ANCHOR=none
trap '"$BIN" stop home >/dev/null 2>&1; "$BIN" remove home >/dev/null 2>&1; daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create dns home -p "$P" --bind 127.0.0.1 --recursion local --doh "$DOH" --proxy none -s >/dev/null 2>&1
box="$SOCKETLEY_SOCKET.rt/home.resolver/doh-0.sock"
for _ in $(seq 1 100); do [ -S "$box" ] && break; sleep 0.1; done
[ -S "$box" ] || { echo "  FATAL: no DoH mailbox at $box"; exit 2; }

# A question for localhost A naming client 127.0.0.1, framed as the entrance frames it (doh_box.h): "rcode=<n>",
# "refused" (the mailbox closed the connection), "no answer", or why it could not be asked.
ask() { python3 - "$box" <<'PY' 2>&1
import socket, struct, sys
q = struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0) + b"\x09localhost\x00" + struct.pack("!HH", 1, 1)
frame = bytes([1, 4, 0, 0]) + struct.pack("!I", 7) + bytes([127, 0, 0, 1]) + bytes(12) + q
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.settimeout(3)
try:
    s.connect(sys.argv[1])
    s.send(frame)
    m = s.recv(65535)
except socket.timeout:
    print("no answer"); sys.exit()
except (ConnectionResetError, BrokenPipeError):
    # Closed after the question was sent or before it: refused either way.
    print("refused"); sys.exit()
except OSError as e:
    print("not asked:", e.strerror or e); sys.exit()
print("rcode=%d" % (m[5 + 3] & 15) if len(m) >= 5 + 12 else ("refused" if not m else "no answer"))
PY
}
d=$(dirname "$box")
while [ "$d" != / ]; do chmod o+rx "$d" 2>/dev/null; d=$(dirname "$d"); done
chmod 0666 "$box"
expect "this user's question is answered" "$(ask)" "rcode=0"
expect "another user's connection is refused and its question not answered" \
    "$(setpriv --reuid=1 --regid=1 --clear-groups bash -c "$(declare -f ask); box='$box'; ask")" "refused"
expect "and this user is answered still" "$(ask)" "rcode=0"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
