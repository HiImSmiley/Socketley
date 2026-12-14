#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: a shield's tarpit. A connection its trap accepted is banned and then held, not closed: nothing is
# read and the window stays shut; past a quarter of the worker's open-file limit the oldest held one goes with a
# reset; a stopped shield lets every one go with a reset.
#
# What each check would catch:
#   * a trapped connection closed at once, which tells the scanner the port is a trap and frees it for the next
#   * an address that is never banned (loopback) held all the same, a monitor stuck for ten minutes in a scanner's slot
#   * a held connection whose buffer and window stay as wide as a served one's, which feeds the scanner
#   * no limit to what is held, which spends the worker's descriptors on scanners until it cannot accept
#   * the newest let go past the limit instead of the oldest, or the oldest closed with a FIN
#   * a stop that leaves held connections open, or closes them with a FIN and TIME_WAIT on this side
#
# The client is a second network namespace on a veth, since loopback is never banned.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a shield's tarpit ==="
        echo "  SKIP: no unprivileged network namespace here"
        exit 0
    fi
    exec unshare -rn env SL_IN_NETNS=1 BIN="$BIN" bash "$0" "$@"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
has() { if printf '%s' "$2" | grep -qE -- "$3"; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: '$3' not in: $2"; fi; }

echo "=== Integration: a shield's tarpit ==="
ip link set lo up
daemon_isolate shieldtarpit
unset SOCKETLEY_CONFIG
T=$SOCKETLEY_TMPD

unshare -n sleep 100000 &
NSB=$!
CLIENT=""
cleanup() { [ -n "$CLIENT" ] && kill "$CLIENT" 2>/dev/null; kill "$NSB" 2>/dev/null; wait "$NSB" 2>/dev/null; daemon_stop; }
trap cleanup EXIT
sleep 0.2
ip link add st0 type veth peer name st1 netns "/proc/$NSB/ns/net"
ip addr add 10.78.0.1/24 dev st0
ip link set st0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up
inb ip addr add 10.78.0.2/24 dev st1
inb ip addr add 10.78.0.3/24 dev st1
inb ip link set st1 up

# An open-file limit of 128 (soft and hard, so the worker cannot raise it) holds at most 32.
ulimit -n 128
daemon_start "$BIN"
out=$("$BIN" create shield sh -s 2>&1); check "a shield is made" "$out" ""
st=""; for _ in $(seq 1 50); do st=$("$BIN" stats sh 2>&1); printf '%s' "$st" | grep -q '^traps:.*2323' && break; sleep 0.1; done
has "the trap listens on 2323" "$st" "^traps:.*2323"
num() { "$BIN" stats sh 2>&1 | sed -n "s/^$1://p"; }

# Loopback is never banned, so its connection to the trap is let go at once and nothing is held for it.
timeout 3 nc 127.0.0.1 2323 </dev/null >/dev/null 2>&1
check "a never-banned address at the trap is let go at once" "$?" 0
check "and is not tarpitted" "$(num tarpitted)" 0

# The client: one connection from .2 that sends for a second, then 40 from .3, each answering on its stdin's command
# with the state of every connection: open, reset, eof (closed with a FIN) or data.
mkfifo "$T/cmd" "$T/ans"
inb python3 -I -u - "$T/cmd" "$T/ans" <<'EOF' &
import socket, sys, time
cmd, ans = open(sys.argv[1]), open(sys.argv[2], "w", buffering=1)
first = None
many = []
def state(s):
    s.setblocking(True); s.settimeout(0.2)
    try: return "data" if s.recv(1) else "eof"
    except socket.timeout: return "open"
    except ConnectionResetError: return "reset"
    except OSError as e: return "err%d" % e.errno
for line in cmd:
    w = line.split()
    if w[0] == "dial":
        first = socket.create_connection(("10.78.0.1", 2323), timeout=10, source_address=("10.78.0.2", 0))
        first.setblocking(False)
        end = time.time() + 1
        while time.time() < end:
            try: first.send(b"x" * 65536)
            except BlockingIOError: time.sleep(0.05)
        print("ok", file=ans)
    elif w[0] == "first":
        print(state(first), file=ans)
    elif w[0] == "many":
        for _ in range(40):
            many.append(socket.create_connection(("10.78.0.1", 2323), timeout=10, source_address=("10.78.0.3", 0)))
            time.sleep(0.02)
        print("ok", file=ans)
    elif w[0] == "states":
        print(" ".join(state(s) for s in many), file=ans)
    elif w[0] == "close":
        for s in many: s.close()
        print("ok", file=ans)
EOF
CLIENT=$!
exec 7>"$T/cmd" 8<"$T/ans"
# A client that died closes the pipe: the next ask answers empty instead of a SIGPIPE ending the test.
trap '' PIPE
ask() { echo "$1" >&7 || return; local r; read -r -t 30 r <&8; echo "$r"; }

check "a connection to the trap is made" "$(ask dial)" ok

r=""; for _ in $(seq 1 30); do r=$("$BIN" sh why 10.78.0.2 2>&1); printf '%s' "$r" | grep -q banned && break; sleep 0.1; done
has "the handshake at the trap bans the address" "$r" "banned as 10.78.0.2, trap"
sleep 1
check "the trapped connection is held: no FIN, no reset" "$(ask first)" open
# What the kernel may still take for it: the receive buffer and the window's threshold at their floor.
sk=$(ss -tmniH state established 'sport = :2323' 'dst 10.78.0.2')
rb=$(printf '%s' "$sk" | grep -o 'rb[0-9]*' | head -1 | tr -d rb)
th=$(printf '%s' "$sk" | grep -o 'rcv_ssthresh:[0-9]*' | head -1 | cut -d: -f2)
has "its receive buffer is the smallest the kernel has" "$([ -n "$rb" ] && [ "$rb" -le 4608 ] && echo small || echo "rb $rb")" small
has "and the window it may open no wider" "$([ -n "$th" ] && [ "$th" -le 4608 ] && echo small || echo "rcv_ssthresh $th")" small
check "it is counted as tarpitted" "$(num tarpitted)" 1
check "and as held" "$(num tarpit_held)" 1

check "40 more trapped" "$(ask many)" ok
held=""; for _ in $(seq 1 30); do held=$(num tarpit_held); [ "$held" = 32 ] && break; sleep 0.1; done
check "a quarter of the open-file limit is held, no more" "$held" 32
check "the oldest is let go with a reset" "$(ask first)" reset
states=$(ask states)
check "then the oldest of the others, and the newest kept" "$states" \
    "$(printf 'reset %.0s' $(seq 8); printf 'open %.0s' $(seq 31); echo open)"

"$BIN" stop sh >/dev/null 2>&1
for _ in $(seq 1 50); do "$BIN" ls 2>&1 | grep -w sh | grep -qv running && break; sleep 0.1; done
sleep 0.3
check "a stopped shield lets each go with a reset" "$(ask states | tr ' ' '\n' | sed -n '9,40p' | sort -u)" reset
ask close >/dev/null
sleep 0.3
check "and leaves no TIME_WAIT on its side once the scanner closes too" "$(ss -tanH state time-wait 'sport = :2323' 'dst 10.78.0.0/24' | wc -l)" 0

exec 7>&- 8<&-
[ "$FAIL" -gt 0 ] && tail -8 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'
echo "=== Results: $PASS passed, $FAIL failed ==="
exit "$FAIL"
