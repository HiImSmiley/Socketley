#!/usr/bin/env bash
# Integration test: the zones a validating resolver remembers the trust of are bounded.
#
# ─── WHAT WENT WRONG ────────────────────────────────────────────────────────
#
# The validator kept one entry for every zone whose trust it had looked at and let none go: whoever has a domain can
# delegate as many zones under it as they like, and one question into each left an entry for good.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the table growing with the zones asked into: `trust_zones` above 16,384 after 18,000 delegated zones
#   * the path not taken at all: fewer than 8,000 entries at any time while the questions are out
#   * the bound costing answers: fewer than 17,000 of the 18,000 names answered, or an ordinary name not answered after
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
export BIN
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_lab_dns.sh"

echo "=== Integration: a resolver's table of zone trust is bounded ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
lab_enter "$@"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

daemon_isolate resolver_trust
T="$SOCKETLEY_TMPD"
STUB=""
cleanup() {
    [ -n "$STUB" ] && kill "$STUB" 2>/dev/null
    for r in it many $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

# The network: the signed lab, under it many.lab, unsigned, served by a dns runtime of the test's own from a zone file
# of 18,000 delegations z<k>.many.lab, each to the one server at 127.3.0.1 -- the test's, which answers any name's A.
cat > "$T/any.py" <<'PY'
import socket, struct
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
u.bind(("127.3.0.1", 53)); print("bound", flush=True)
while True:
    m, a = u.recvfrom(4096)
    off = 12; labels = []
    while m[off]: labels.append(off); off += 1 + m[off]
    end = off + 1; qtype = struct.unpack(">H", m[end:end + 2])[0]
    if qtype == 1:
        r = m[:2] + struct.pack(">HHHHH", 0x8400, 1, 1, 0, 0) + m[12:end + 4] + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([192, 0, 2, 5])
    else:
        apex = struct.pack(">H", 0xC000 | labels[-3]) if len(labels) >= 3 else b"\xc0\x0c"
        rd = apex + apex + struct.pack(">IIIII", 1, 60, 60, 60, 60)
        r = m[:2] + struct.pack(">HHHHH", 0x8400, 1, 0, 1, 0) + m[12:end + 4] + apex + struct.pack(">HHIH", 6, 1, 60, len(rd)) + rd
    u.sendto(r, a)
PY
python3 "$T/any.py" > "$T/any.out" 2>&1 & STUB=$!
for _ in $(seq 1 100); do grep -q bound "$T/any.out" 2>/dev/null && break; sleep 0.1; done
grep -q bound "$T/any.out" 2>/dev/null || { echo "  FATAL: the answering server never bound"; cat "$T/any.out"; exit 2; }

ZONES=18000
{
    printf '$ORIGIN many.lab.\n$TTL 3600\n@ IN SOA ns hostmaster ( 1 1800 900 604800 300 )\n  IN NS ns\nns IN A 127.3.0.2\n'
    awk -v n=$ZONES 'BEGIN { for (k = 0; k < n; ++k) printf "z%d IN NS n.z%d\nn.z%d IN A 127.3.0.1\n", k, k, k }'
} > "$T/many.zone"

export LAB_OTHER_EXTRA='* IN A 192.0.2.1'
export LAB_TLD_EXTRA=$'many IN NS ns.many\nns.many IN A 127.3.0.2'
lab_env
export SOCKETLEY_DNS_TRUST_ANCHOR="$T/anchor"
daemon_start "$BIN"
lab_up "$T" signed || { echo "  FATAL: the lab did not come up"; "$BIN" ps 2>&1 | head -8; tail -5 "$SOCKETLEY_DLOG"; exit 2; }
"$BIN" create dns many -p 53 --bind 127.3.0.2 --zone "$T/many.zone" --proxy none --rrl 0 -s >/dev/null 2>&1 \
    || bad "the zone of 18,000 delegations is served" "$(tail -3 "$SOCKETLEY_DLOG")"
lab_wait 127.3.0.2 53 || { echo "  FATAL: many.lab's server did not come up"; "$BIN" ps 2>&1 | head -8; exit 2; }
"$BIN" create dns it -p 5300 --bind 127.0.0.1 --recursion local -s >/dev/null 2>&1 || bad "a resolver is made" "$(tail -3 "$SOCKETLEY_DLOG")"
lab_wait 127.0.0.1 5300
stat() { "$BIN" stats "$1" 2>/dev/null | awk -F: -v k="$2" '$1==k{print $2}'; }

# `count` questions x.z<i>.many.lab, `window` out at a time, each asked again once after 3 s; how many were answered.
cat > "$T/ask.py" <<'PY'
import socket, struct, sys, select, time
host, port, count, window, limit = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
def q(i):
    name = "x.z%d.many.lab" % i
    return struct.pack(">HHHHHH", i & 0xFFFF, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
out = {}; again = set(); got = set(); sent = 0; end = time.time() + limit
while (sent < count or out) and time.time() < end:
    while sent < count and len(out) < window:
        s.sendto(q(sent), (host, port)); out[sent] = time.time(); sent += 1
    if select.select([s], [], [], 0.2)[0]:
        while select.select([s], [], [], 0)[0]:
            m = s.recv(4096)
            # The zone's number read back from the name: IDs wrap at 65,536, the names do not.
            k = int(m[16:15 + m[14]].decode()); out.pop(k, None)
            if m[3] & 0x0F == 0 and m[7]: got.add(k)
    now = time.time()
    for k, t in list(out.items()):
        if now - t > 3:
            if k in again: del out[k]
            else: again.add(k); out[k] = now; s.sendto(q(k), (host, port))
print(sent, len(got))
PY

first=$(dig +short +tries=1 +time=5 @127.0.0.1 -p 5300 x.z17999.many.lab A 2>/dev/null)
[ "$first" = "192.0.2.5" ] && ok "a name of a delegated zone is answered" || bad "a name of a delegated zone is answered" "${first:-<nothing>}"

# ── one question into each zone ─────────────────────────────────────────────
python3 "$T/ask.py" 127.0.0.1 5300 $ZONES 400 150 > "$T/flood.out" &
FLOOD=$!
most=0
while kill -0 $FLOOD 2>/dev/null; do
    n=$(stat it trust_zones); [ "${n:-0}" -gt "$most" ] && most=$n
    sleep 0.3
done
wait $FLOOD
n=$(stat it trust_zones); [ "${n:-0}" -gt "$most" ] && most=$n
read -r sent got < "$T/flood.out"
[ "${got:-0}" -ge 17000 ] && ok "one name in each of $ZONES zones is answered ($got)" || bad "one name in each of $ZONES zones is answered" "$got of $sent"
[ "$most" -ge 8000 ] && ok "each zone asked into has its trust remembered ($most entries at most)" \
    || bad "each zone asked into has its trust remembered" "$most entries at most"
[ "$most" -le 16384 ] && ok "and the table stays at its bound of 16,384" || bad "and the table stays at its bound of 16,384" "$most entries"
late=$(dig +short +tries=1 +time=5 @127.0.0.1 -p 5300 late.other.lab A 2>/dev/null)
[ "$late" = "192.0.2.1" ] && ok "an ordinary name is answered after" || bad "an ordinary name is answered after" "${late:-<nothing>}"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 5 ] || exit 1
