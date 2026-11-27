#!/usr/bin/env bash
# Integration test: the connections a resolver holds open to upstream servers are bounded.
#
# ─── WHAT WENT WRONG ────────────────────────────────────────────────────────
#
# A resolver's TCP and TLS connections to upstream servers, one an address and kept ten seconds or more after their
# last question, had no count: a zone that lists hundreds of addresses and answers every UDP question truncated had
# a connection opened to each, a descriptor each, for every name asked of it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the upstream connections growing with the addresses a zone names: more than 256 of the resolver's TCP
#     connections to those servers at once
#   * the path not taken at all: fewer than a hundred such connections while the questions are out
#   * the bound costing an ordinary question its answer meanwhile
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
export BIN
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_lab_dns.sh"

echo "=== Integration: a resolver's upstream connections are bounded ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
lab_enter "$@"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

daemon_isolate resolver_bounded
T="$SOCKETLEY_TMPD"
STUB=""
cleanup() {
    [ -n "$STUB" ] && kill "$STUB" 2>/dev/null
    for r in it $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

# The network: the signed lab (lib_lab_dns.sh), whose unsigned child other.lab answers any name, and under lab. 60
# zones z<k>.many.lab, each delegated to 10 servers at 127.1.<k>.1..10 -- a server of the test's own that answers
# every UDP question truncated and holds every TCP connection open without a word.
cat > "$T/silent.py" <<'PY'
import selectors, socket, struct
sel = selectors.DefaultSelector(); held = []
for k in range(60):
    for i in range(1, 11):
        a = ("127.1.%d.%d" % (k, i), 53)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(a); sel.register(u, selectors.EVENT_READ, "udp")
        t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(a); t.listen(64)
        sel.register(t, selectors.EVENT_READ, "tcp")
print("bound", flush=True)
while True:
    for key, _ in sel.select():
        if key.data == "tcp":
            held.append(key.fileobj.accept()[0])
        else:
            m, a = key.fileobj.recvfrom(4096)
            off = 12
            while m[off]: off += 1 + m[off]
            key.fileobj.sendto(m[:2] + struct.pack(">HHHHH", 0x8600, 1, 0, 0, 0) + m[12:off + 5], a)
PY
( ulimit -n 8192; exec python3 "$T/silent.py" > "$T/silent.out" ) & STUB=$!
for _ in $(seq 1 100); do grep -q bound "$T/silent.out" 2>/dev/null && break; sleep 0.1; done
grep -q bound "$T/silent.out" 2>/dev/null || { echo "  FATAL: the silent servers never bound"; exit 2; }

export LAB_OTHER_EXTRA='* IN A 192.0.2.1'
LAB_TLD_EXTRA=$(for k in $(seq 0 59); do for i in $(seq 1 10); do
    printf 'z%d.many IN NS n%d.z%d.many\nn%d.z%d.many IN A 127.1.%d.%d\n' "$k" "$i" "$k" "$i" "$k" "$k" "$i"; done; done)
lab_env
export SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
daemon_start "$BIN"
lab_up "$T" signed || { echo "  FATAL: the lab did not come up"; "$BIN" ps 2>&1 | head -8; tail -5 "$SOCKETLEY_DLOG"; exit 2; }
# `it` resolves from the lab's root and validates.
"$BIN" create dns it -p 5300 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1 || bad "a resolver is made" "$(tail -3 "$SOCKETLEY_DLOG")"
lab_wait 127.0.0.1 5300
stat() { "$BIN" stats "$1" 2>/dev/null | awk -F: -v k="$2" '$1==k{print $2}'; }

# `count` questions for names nobody asked before, `window` at a time; how many were answered at all.
cat > "$T/ask.py" <<'PY'
import socket, struct, sys, select, time
host, port, count, window, pattern = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
def q(i):
    name = pattern.replace("%d", str(i)).replace("%z", str(i % 60))
    return struct.pack(">HHHHHH", i & 0xFFFF, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
out = got = 0; sent = 0; end = time.time() + float(sys.argv[6])
while (sent < count or out) and time.time() < end:
    while sent < count and out < window:
        s.sendto(q(sent), (host, port)); sent += 1; out += 1
    if select.select([s], [], [], 0.5)[0]:
        while select.select([s], [], [], 0)[0]:
            s.recv(4096); got += 1; out -= 1
print(sent, got)
PY

first=$(dig +short +tries=1 +time=5 @127.0.0.1 -p 5300 first.other.lab A 2>/dev/null)
[ "$first" = "192.0.2.1" ] && ok "the resolver answers a name of the lab" || bad "the resolver answers a name of the lab" "${first:-<nothing>}"

# ── the upstream connections ────────────────────────────────────────────────
python3 "$T/ask.py" 127.0.0.1 5300 1800 1800 "x%d.z%z.many.lab" 14 > "$T/flood.out" &
FLOOD=$!
most=0; answered=""
for i in $(seq 1 24); do
    n=$(ss -Htn state established "( dport = :53 )" 2>/dev/null | grep -c "127\.1\.")
    [ "$n" -gt "$most" ] && most=$n
    [ "$i" = 8 ] && answered=$(dig +short +tries=1 +time=3 @127.0.0.1 -p 5300 late.other.lab A 2>/dev/null)
    sleep 0.5
done
wait $FLOOD
[ "$most" -gt 100 ] && ok "zones of 600 addresses that answer truncated have the resolver open TCP connections ($most at most)" \
    || bad "zones of 600 addresses that answer truncated have the resolver open TCP connections" "$most at most"
# 256 are kept; one given up for a new one is closed a turn or two later, once the ring has given back its polls, so
# under load a few more show for a moment. Without the bound there is one an address: over 500 here.
[ "$most" -le 384 ] && ok "and holds them near its bound of 256, not one an address" || bad "and holds them near its bound of 256, not one an address" "$most TCP connections to port 53 at once"
[ "$answered" = "192.0.2.1" ] && ok "an ordinary name is answered meanwhile" || bad "an ordinary name is answered meanwhile" "${answered:-<nothing>}"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 4 ] || exit 1
