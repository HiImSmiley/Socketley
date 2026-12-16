#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: a shield without the rights for XDP bans at accept. A runtime with --shield closes a banned
# address's connection without a word; `ls` says XDP is off and why; a ban outlives a restart of the daemon with the
# time it had left; `why` names the ban and `unban` lifts it.
#
# What each check would catch:
#   * a ban the runtime never reads: the client in the other namespace still served
#   * a banned connection answered (a 503, a word) instead of closed, which tells a scanner it was seen
#   * a shield that cannot load XDP saying nothing, or failing to start instead of banning at accept
#   * loopback, or this machine's own address, banned by hand
#   * bans lost on a restart, or brought back with their whole time again
#   * `unban` that leaves the address refused
#   * a runtime's --shield not kept over a restart, or `--no-shield` not taking it away
#
# Loopback and the machine's own addresses are never banned, so the client is a second network namespace on a veth.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a shield bans at accept ==="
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

echo "=== Integration: a shield bans at accept ==="
ip link set lo up
daemon_isolate shieldacc
unset SOCKETLEY_CONFIG
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1940))

# The client: a network namespace held open by a sleeper, on a veth.
unshare -n sleep 100000 &
NSB=$!
cleanup() { kill "$NSB" 2>/dev/null; wait "$NSB" 2>/dev/null; daemon_stop; }
trap cleanup EXIT
sleep 0.2
ip link add sa0 type veth peer name sa1 netns "/proc/$NSB/ns/net"
ip addr add 10.77.0.1/24 dev sa0
ip link set sa0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up
inb ip addr add 10.77.0.2/24 dev sa1
inb ip addr add 10.77.0.3/24 dev sa1
inb ip link set sa1 up

daemon_start "$BIN"
mkdir -p "$T/site"; echo hello > "$T/site/index.html"
out=$("$BIN" create shield sh -s 2>&1); check "a shield is made" "$out" ""
out=$("$BIN" create web site -p "$P" --bind 10.77.0.1 --root "$T/site" --shield sh -s 2>&1); check "a web runtime with --shield is made" "$out" ""
for _ in $(seq 1 50); do ss -ltn "sport = :$P" | grep -q LISTEN && break; sleep 0.1; done

# get FROM: the body, or curl's exit code when nothing came back.
get() { local o rc; o=$(inb curl -s -m 3 --interface "$1" "http://10.77.0.1:$P/index.html"); rc=$?; case $rc in 0) echo "$o" ;; 52|56) echo closed ;; *) echo "rc=$rc" ;; esac; }
check "before a ban the client is served" "$(get 10.77.0.2)" hello

has "without CAP_BPF the shield says XDP is off, and why, in ls" "$("$BIN" ls 2>&1 | grep -w sh)" "XDP off"
has "and in stats" "$("$BIN" stats sh 2>&1)" "xdp:off"

out=$("$BIN" sh ban 10.77.0.2 1h 2>&1); check "ban takes an address and a duration" "$out" ""
# The ban file is written within 50 ms and read again by a runtime at most every 100 ms.
r=""; for _ in $(seq 1 30); do r=$(get 10.77.0.2); [ "$r" != hello ] && break; sleep 0.1; done
check "a banned address is closed without an answer" "$r" closed
check "another address of the same machine is still served" "$(get 10.77.0.3)" hello
has "the refusal is counted as banned" "$("$BIN" stats site 2>&1)" "^shed_banned:[1-9]"
has "why names the ban, its reason and where it is enforced" "$("$BIN" sh why 10.77.0.2 2>&1)" \
    "10.77.0.2: banned as 10.77.0.2, manual from hand, (59m|1h)[^,]* left, refused at accept"
has "bans lists it" "$("$BIN" sh bans 2>&1)" "^10.77.0.2 +manual +(59m|1h)"
has "and --json too" "$("$BIN" sh bans --json 2>&1)" '"prefix":"10.77.0.2","reason":"manual","source":"hand"'
has "loopback is never banned" "$("$BIN" sh ban 127.0.0.1 2>&1)" "never banned \(loopback\)"
has "nor this machine's own address" "$("$BIN" sh ban 10.77.0.1 2>&1)" "never banned \(this machine's own address\)"
has "why says so too" "$("$BIN" sh why 127.0.0.1 2>&1)" "never banned"

# A restart: the ban comes back with the time it had left, and the web runtime with its --shield.
left0=$("$BIN" sh bans --json 2>&1 | sed -n 's/.*"left":\([0-9]*\).*/\1/p')
sleep 3
kill "$SOCKETLEY_DPID"; wait "$SOCKETLEY_DPID" 2>/dev/null
daemon_start "$BIN"
for _ in $(seq 1 50); do ss -ltn "sport = :$P" | grep -q LISTEN && break; sleep 0.1; done
r=""; for _ in $(seq 1 30); do r=$(get 10.77.0.2); [ "$r" = closed ] && break; sleep 0.1; done
check "after a restart the address is still refused" "$r" closed
left=$("$BIN" sh bans --json 2>&1 | sed -n 's/.*"left":\([0-9]*\).*/\1/p')
has "with the time it had left, not the whole hour again" "$([ -n "$left" ] && [ "$left" -le $((left0 - 3)) ] && [ "$left" -gt $((left0 - 60)) ] && echo kept || echo "$left0 then $left")" kept

out=$("$BIN" sh unban 10.77.0.2 2>&1); check "unban lifts it" "$out" ""
r=""; for _ in $(seq 1 30); do r=$(get 10.77.0.2); [ "$r" = hello ] && break; sleep 0.1; done
check "and the address is served again" "$r" hello
check "why says so" "$("$BIN" sh why 10.77.0.2 2>&1)" "10.77.0.2: not banned"
has "unban of what is not banned says so" "$("$BIN" sh unban 10.77.0.2 2>&1)" "is not banned"

# A network banned; --no-shield takes the runtime off the shield.
"$BIN" sh ban 10.77.0.0/24 >/dev/null 2>&1
r=""; for _ in $(seq 1 30); do r=$(get 10.77.0.3); [ "$r" = closed ] && break; sleep 0.1; done
check "a banned network refuses each address in it" "$r" closed
out=$("$BIN" edit site --no-shield 2>&1); check "--no-shield is taken while running" "$out" ""
r=""; for _ in $(seq 1 30); do r=$(get 10.77.0.3); [ "$r" = hello ] && break; sleep 0.1; done
check "and the runtime serves the banned network again" "$r" hello

# ls of an idle runtime looks at its shield's ban file itself: the worker's figures date from its last event, and a
# shield that came up after it (a daemon's restart brings them up in any order) left the note "not running" standing.
P2=$((P + 1))
out=$("$BIN" create shield late -s 2>&1); check "a second shield is made" "$out" ""
out=$("$BIN" create web idle -p "$P2" --bind 10.77.0.1 --root "$T/site" --shield late -s 2>&1)
check "a runtime names it" "$out" ""
for _ in $(seq 1 50); do ss -ltn "sport = :$P2" | grep -q LISTEN && break; sleep 0.1; done
BF=""; for _ in $(seq 1 30); do BF=$(find "$HOME" -path '*/shield/late/bans' 2>/dev/null | head -1); [ -n "$BF" ] && break; sleep 0.1; done
has "the shield wrote its ban file" "$BF" "/shield/late/bans$"
# The file away, the figures published as they stand then, and the file back with no event for the worker.
sleep 5; mv "$BF" "$BF.away"; sleep 0.3
has "with its ban file gone the runtime says so" "$("$BIN" stats idle 2>&1)" "note:shield late is not running"
sleep 3; mv "$BF.away" "$BF"; sleep 3
check "ls says nothing of a shield whose ban file is there, with no connection to the runtime since" \
    "$("$BIN" ls 2>&1 | grep -w idle | grep -c 'is not running')" 0

[ "$FAIL" -gt 0 ] && tail -8 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'
echo "=== Results: $PASS passed, $FAIL failed ==="
exit "$FAIL"
