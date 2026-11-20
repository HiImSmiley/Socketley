#!/usr/bin/env bash
# Integration test: a resolver's mailbox answers this user and not another, by the credentials each datagram carries.
#
# The mailbox (daemon.resolver's resolve-<shard>.sock) is a unix datagram socket, which has no one peer to ask about;
# the resolver takes the sender's uid from each datagram (SO_PASSCRED, SCM_CREDENTIALS) and answers only this user, root
# and the packaged daemon's account (peer_trusted). The test runs in a user namespace of two users (lib_userns_two.sh:
# uid 0 is this user, uid 1 another), opens the mailbox's directories and socket to everyone so that nothing but the
# credentials stands in the way, and asks the same question as each.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

if [ -z "${SL_IN_USERNS:-}" ]; then
    echo "=== Integration: the mailbox answers this user alone ==="
    command -v newuidmap >/dev/null 2>&1 && command -v setpriv >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1 || {
        echo "  SKIP: newuidmap, setpriv and python3 are required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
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

daemon_isolate mailbox_foreign
P=$((SL_PORT_BASE + 1979))
unset SOCKETLEY_CONFIG
trap '"$BIN" stop rs >/dev/null 2>&1; "$BIN" remove rs >/dev/null 2>&1; daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create dns rs -p "$P" --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1
box="$SOCKETLEY_SOCKET.rt/rs.resolver/resolve-0.sock"
for _ in $(seq 1 100); do [ -S "$box" ] && break; sleep 0.1; done
[ -S "$box" ] || { echo "  FATAL: no mailbox at $box"; exit 2; }
# Every directory down to the mailbox, and the socket, open to anyone: only the resolver's own check is left.
d=$(dirname "$box")
while [ "$d" != / ]; do chmod o+rx "$d" 2>/dev/null; d=$(dirname "$d"); done
chmod 0666 "$box"

# localhost's A asked of the mailbox: "rcode=<n>", "sent, no answer", or why it could not be sent.
ask() { python3 - "$box" <<'PY' 2>&1
import socket, struct, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind("")
s.settimeout(2)
q = struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0) + b"\x09localhost\x00" + struct.pack("!HH", 1, 1)
try:
    s.sendto(q, sys.argv[1])
except OSError as e:
    print("not sent:", e.strerror); sys.exit()
try:
    m = s.recv(65535)
    print("rcode=%d" % (m[3] & 15))
except socket.timeout:
    print("sent, no answer")
PY
}
expect "this user is answered" "$(ask)" "rcode=0"
expect "another user's datagram reaches the socket and is not answered" \
    "$(setpriv --reuid=1 --regid=1 --clear-groups bash -c "$(declare -f ask); box='$box'; ask")" "sent, no answer"
expect "and this user is answered still" "$(ask)" "rcode=0"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
