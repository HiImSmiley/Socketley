#!/usr/bin/env bash
# Integration test: --mdns -- .local names asked on the link for unicast clients (RFC 6762 5.1), and this machine's
# name and its runtimes' services answered and announced by multicast DNS-SD (RFC 6763).
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   relay     a .local name a device on the link answers: answered to a unicast client, its TTL cut to 10 s; one no
#             device answers: NXDOMAIN; counted as mdns_answers
#   host      <hostname>.local answered with the LAN interface's address
#   dns-sd    a running mqtt runtime is a _mqtt._tcp instance ("<runtime> on <host>") with its port in SRV; listed under
#             _services._dns-sd._udp; gone once the runtime stops
#   guard     a packet to port 5353 whose IP TTL is not 255 is ignored and counted (mdns_refused_ttl)
#
# Everything happens on the dummy interface of lib_lab_dns.sh's namespace: nothing reaches a real link.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }
lacks() { case "$2" in *"$3"*) bad "$1" "'$3' in: $2" ;; *) ok "$1" ;; esac; }

echo "=== Integration: mDNS and DNS-SD ==="
for c in dig python3 ip; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
# The lab's dummy interface carries multicast here.
ip link set lab0 multicast on 2>/dev/null
ip route add 224.0.0.0/4 dev lab0 2>/dev/null

daemon_isolate resolver_mdns
T="$SOCKETLEY_TMPD"
PEER=""
cleanup() {
    [ -n "$PEER" ] && kill "$PEER" 2>/dev/null
    for r in rs broker; do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs broker; do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

H=$(hostname -s | tr 'A-Z' 'a-z')
ask() { python3 "$HERE/lib_mdns.py" ask 10.250.0.1 "$1" "$2" 2>/dev/null; }
st() { "$BIN" stats rs 2>/dev/null | awk -F: -v k="$1" '$1==k{s+=$2; n++} END{if (n) print s}'; }

python3 "$HERE/lib_mdns.py" peer 10.250.0.1 printer.local 10.250.0.9 > "$T/peer.out" 2>&1 &
PEER=$!
for _ in $(seq 1 50); do grep -q ready "$T/peer.out" 2>/dev/null && break; sleep 0.1; done

lab_env
daemon_start "$BIN"
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --mdns --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sleep 1

# ── relay ───────────────────────────────────────────────────────────────────
a=$(dig +tries=1 +time=4 @127.0.0.1 printer.local A +noall +answer 2>/dev/null)
has "a device's .local name answered to a unicast client" "$a" "10.250.0.9"
ttl=$(awk '{print $2; exit}' <<<"$a")
if [ "${ttl:-99}" -le 10 ] 2>/dev/null; then ok "its TTL cut to 10 s ($ttl)"; else bad "its TTL cut to 10 s" "$ttl"; fi
has "a name no device answers: NXDOMAIN" "$(dig +tries=1 +time=4 @127.0.0.1 nobody-here.local A 2>/dev/null)" "status: NXDOMAIN"
sleep 0.5
if [ "$(st mdns_answers)" -ge 1 ] 2>/dev/null; then ok "counted as mdns_answers"; else bad "counted as mdns_answers" "$(st mdns_answers)"; fi

# ── host ────────────────────────────────────────────────────────────────────
has "this machine's name answered on the link" "$(ask "$H.local" A)" "$H.local. A"
has "with the LAN interface's address" "$(ask "$H.local" A)" "10.250.0.1"

# ── DNS-SD ──────────────────────────────────────────────────────────────────
"$BIN" create mqtt broker -p 18830 --anonymous -s >/dev/null 2>&1
sleep 3
ptr=$(ask _mqtt._tcp.local PTR)
has "a running mqtt runtime is a _mqtt._tcp instance" "$ptr" "broker on $H._mqtt._tcp.local."
# The instance's name holds blanks ("broker on <host>"): everything after the TTL.
inst=$(awk '$2=="PTR" && $1=="_mqtt._tcp.local." {$1=$2=$3=""; sub(/^ +/, ""); print; exit}' <<<"$ptr")
has "its SRV names the port and the host" "$(ask "${inst%.}" SRV)" "0 0 18830 $H.local."
has "listed among the service types" "$(ask _services._dns-sd._udp.local PTR)" "_mqtt._tcp.local."
"$BIN" stop broker >/dev/null 2>&1
# The machine's service list is rewritten by the daemon and read again by the resolver's tick: up to 10 s.
for _ in $(seq 1 10); do sleep 1; case "$(ask _mqtt._tcp.local PTR)" in *"broker on $H"*) ;; *) break ;; esac; done
lacks "gone once it stops" "$(ask _mqtt._tcp.local PTR)" "broker on $H"

# ── guard ───────────────────────────────────────────────────────────────────
python3 "$HERE/lib_mdns.py" ttl64 10.250.0.1 "$H.local" 2>/dev/null
# The responder's thread reads it between its own sends, which the goodbyes above can hold for a while: up to 3 s.
for _ in $(seq 1 30); do [ "$(st mdns_refused_ttl)" -ge 1 ] 2>/dev/null && break; sleep 0.1; done
if [ "$(st mdns_refused_ttl)" -ge 1 ] 2>/dev/null; then ok "a TTL-64 packet ignored and counted"; else
    bad "a TTL-64 packet ignored and counted" "$(st mdns_refused_ttl)"; fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
