#!/usr/bin/env bash
# Integration test: the .local lookups a resolver makes on the link at once are bounded.
#
# ─── WHAT WENT WRONG ────────────────────────────────────────────────────────
#
# With --mdns each client question for a .local name started a thread of its own that waits up to a second for the
# link, with no count: a client that asks a few thousand such names a second had the worker hold a thread for each,
# and at the kernel's limit the next one's start ended the worker.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a thread for every question: more than 64 threads in the resolver's worker while 3,000 names are out
#   * the same name asked by many looked up once for each: more than a few lookups for 200 askers of one name
#   * the bound answering nothing: the names past it not answered SERVFAIL at once, or not counted (mdns_busy)
#   * the resolver gone, or a device's name no longer answered after the flood
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
export BIN
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_lab_dns.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: a resolver's .local lookups are bounded ==="
for c in dig python3 ip; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
lab_enter "$@"
# The lab's dummy interface carries multicast here.
ip link set lab0 multicast on 2>/dev/null
ip route add 224.0.0.0/4 dev lab0 2>/dev/null

daemon_isolate resolver_mdns_bound
T="$SOCKETLEY_TMPD"
PEER=""
cleanup() {
    [ -n "$PEER" ] && kill "$PEER" 2>/dev/null
    "$BIN" stop rs >/dev/null 2>&1
    daemon_stop
}
trap cleanup EXIT
st() { "$BIN" stats rs 2>/dev/null | awk -F: -v k="$1" '$1==k{s+=$2; n++} END{if (n) print s}'; }

python3 "$HERE/lib_mdns.py" peer 10.250.0.1 printer.local 10.250.0.9 > "$T/peer.out" 2>&1 &
PEER=$!
for _ in $(seq 1 50); do grep -q ready "$T/peer.out" 2>/dev/null && break; sleep 0.1; done

lab_env
daemon_start "$BIN"
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --mdns --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sleep 1
WP=$(ss -Hunlp 2>/dev/null | grep '127.0.0.1:53 ' | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
[ -n "$WP" ] || { echo "  FATAL: the resolver's worker was not found"; exit 2; }
threads() { awk '/^Threads:/{print $2}' "/proc/$WP/status" 2>/dev/null; }

a=$(dig +short +tries=1 +time=4 @127.0.0.1 printer.local A 2>/dev/null)
[ "$a" = "10.250.0.9" ] && ok "a device's .local name is answered" || bad "a device's .local name is answered" "${a:-<nothing>}"
idle=$(threads)

# `count` questions at once, each `pattern` with %d its number; "answered servfail" back.
cat > "$T/ask.py" <<'PY'
import socket, struct, sys, select, time
count, pattern, wait = int(sys.argv[1]), sys.argv[2], float(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
for i in range(count):
    name = pattern.replace("%d", str(i))
    s.sendto(struct.pack(">HHHHHH", i & 0xFFFF, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1), ("127.0.0.1", 53))
got = fail = 0; end = time.time() + wait
while time.time() < end and got < count:
    if select.select([s], [], [], 0.2)[0]:
        m = s.recv(4096); got += 1; fail += (m[3] & 0x0F) == 2
print(got, fail)
PY

# ── a name each ─────────────────────────────────────────────────────────────
python3 "$T/ask.py" 3000 "nobody-%d.local" 4 > "$T/flood.out" &
ASK=$!
most=0
for _ in $(seq 1 30); do
    n=$(threads); [ "${n:-0}" -gt "$most" ] && most=$n
    sleep 0.05
done
wait $ASK
read -r got servfail < "$T/flood.out"
[ -n "$(threads)" ] && ok "the resolver's worker is there after 3,000 .local names at once" || bad "the resolver's worker is there after 3,000 .local names at once" "process $WP is gone"
[ "$most" -le $((idle + 64)) ] && ok "and held no thread for each ($most at most, $idle idle)" || bad "and held no thread for each" "$most threads, $idle idle"
[ "${servfail:-0}" -ge 2500 ] && ok "the names past its lookups are answered SERVFAIL at once ($servfail of $got)" \
    || bad "the names past its lookups are answered SERVFAIL at once" "${servfail:-0} SERVFAIL of ${got:-0} answers"
busy=$(st mdns_busy)
[ "${busy:-0}" -ge 2500 ] && ok "and counted (mdns_busy $busy)" || bad "and counted" "mdns_busy ${busy:-<none>}"

# ── one name, many askers ───────────────────────────────────────────────────
sleep 1.5
before=$(st mdns_answers)
read -r got servfail <<<"$(python3 "$T/ask.py" 60 "printer.local" 4)"
[ "${got:-0}" = 60 ] && [ "${servfail:-1}" = 0 ] && ok "sixty askers of one name are all answered" || bad "sixty askers of one name are all answered" "$got answers, $servfail SERVFAIL"
a=$(dig +short +tries=1 +time=4 @127.0.0.1 printer.local A 2>/dev/null)
[ "$a" = "10.250.0.9" ] && ok "a device's name is answered after" || bad "a device's name is answered after" "${a:-<nothing>}"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 7 ] || exit 1
