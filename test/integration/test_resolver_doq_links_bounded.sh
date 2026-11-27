#!/usr/bin/env bash
# Integration test: the QUIC connections a resolver holds open to authoritative servers are bounded.
#
# ─── WHAT WENT WRONG ────────────────────────────────────────────────────────
#
# With --dot-probe a resolver asks an authority that answers DoQ over QUIC, one connection an address, kept thirty
# seconds past its last question -- with no count. Whoever has a domain names as many addresses as they like for its
# zones' servers and answers DoQ on each: a connection's memory for every one of them, for a question into each.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the connections growing with the addresses asked: `upstream_doq_links` above 256 after 400 servers
#   * the path not taken at all: fewer than 300 connections made, or fewer than 200 held at any time
#   * the bound costing answers: a round in which a zone's name is not answered, or none after
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
export BIN
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_lab_dns.sh"

echo "=== Integration: a resolver's QUIC connections to authorities are bounded ==="
for c in python3 dig openssl; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done
lab_enter "$@"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

daemon_isolate resolver_doq_links
T="$SOCKETLEY_TMPD"
cleanup() {
    for r in it $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    if [ -f "$T/d2/pid" ]; then
        HOME="$T/d2" SOCKETLEY_SOCKET="$T/d2/d.sock" "$BIN" stop qauth >/dev/null 2>&1
        kill "$(cat "$T/d2/pid")" 2>/dev/null
    fi
    daemon_stop
}
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=whatever.invalid" \
    -keyout "$T/auth.key" -out "$T/auth.pem" >/dev/null 2>&1

# The network: the lab, and under lab. 400 zones z<k>.q.lab, each delegated to one server of its own at
# 127.4.<k/200>.<k%200+1> -- all of them the one runtime `qauth`, bound to every address, which answers any name
# below q.lab from a wildcard and speaks DoT and DoQ on 853.
ZONES=400
printf '$ORIGIN q.lab.\n$TTL 3600\n@ IN SOA ns hostmaster ( 1 1800 900 604800 300 )\n  IN NS ns\nns IN A 127.4.0.1\n* IN A 192.0.2.6\n' > "$T/q.zone"
export LAB_TLD_EXTRA=$(awk -v n=$ZONES 'BEGIN { for (k = 0; k < n; ++k)
    printf "z%d.q IN NS n.z%d.q\nn.z%d.q IN A 127.4.%d.%d\n", k, k, k, int(k / 200), k % 200 + 1 }')
lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; "$BIN" ps 2>&1 | head -8; tail -5 "$SOCKETLEY_DLOG"; exit 2; }
# The lab's root and lab. servers made again with a port 853 of their own: qauth is bound to every address, and a
# probe of their 853 would otherwise reach it and take its answers for theirs (RFC 9539 checks no certificate).
for pair in "labroot 127.0.0.40 root.zone" "labtld 127.0.0.41 lab.zone"; do
    read -r rt addr zf <<<"$pair"
    "$BIN" stop "$rt" >/dev/null 2>&1; "$BIN" remove "$rt" >/dev/null 2>&1
    "$BIN" create dns "$rt" -p 53 --bind "$addr" --zone "$T/$zf" --proxy none --rrl 0 --dot 853 --doq 853 --tls \
        --cert "$T/auth.pem" --key "$T/auth.key" -s >/dev/null 2>&1 || { echo "  FATAL: $rt was not made again: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
    lab_wait "$addr" 53 && lab_wait "$addr" 853 udp || { echo "  FATAL: $rt never bound 53 and 853"; exit 2; }
done
# qauth has a daemon of its own: one daemon refuses a runtime on every address beside others on the same port.
mkdir -p "$T/d2"
( export HOME="$T/d2" SOCKETLEY_SOCKET="$T/d2/d.sock"; unset SOCKETLEY_CONFIG SOCKETLEY_STATE_DIR
  "$BIN" daemon > "$T/d2/log" 2>&1 &
  echo $! > "$T/d2/pid"
  for _ in $(seq 1 100); do [ -S "$SOCKETLEY_SOCKET" ] && break; sleep 0.1; done
  # One client address may hold a sixteenth of a DoQ server's connections, and every question here comes from one.
  "$BIN" create dns qauth -p 53 --zone "$T/q.zone" --proxy none --rrl 0 --dot 853 --doq 853 --tls \
      --max-connections 16384 \
      --cert "$T/auth.pem" --key "$T/auth.key" -s > "$T/qauth.out" 2>&1 ) \
    || { echo "  FATAL: qauth was not made: $(cat "$T/qauth.out") $(tail -3 "$T/d2/log")"; exit 2; }
lab_wait 0.0.0.0 53 || { echo "  FATAL: qauth never bound: $(tail -3 "$T/d2/log")"; exit 2; }
lab_wait 0.0.0.0 853 udp || { echo "  FATAL: qauth's DoQ never bound: $(tail -3 "$T/d2/log")"; exit 2; }
"$BIN" create dns it -p 5300 --bind 127.0.0.1 --recursion local --dot-probe --shards 1 -s >/dev/null 2>&1 \
    || bad "a resolver is made" "$(tail -3 "$SOCKETLEY_DLOG")"
lab_wait 127.0.0.1 5300
stat() { "$BIN" stats "$1" 2>/dev/null | awk -F: -v k="$2" '$1==k{s+=$2; n++} END{if (n) print s}'; }

# One question <label>.z<k>.q.lab into each zone, `window` out at a time; how many were answered 192.0.2.6.
cat > "$T/ask.py" <<'PY'
import socket, struct, sys, select, time
port, count, window, label, limit = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], float(sys.argv[5])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
def q(i):
    name = "%s.z%d.q.lab" % (label, i)
    return struct.pack(">HHHHHH", i, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
out = {}; got = set(); sent = 0; end = time.time() + limit
while (sent < count or out) and time.time() < end:
    while sent < count and len(out) < window:
        s.sendto(q(sent), ("127.0.0.1", port)); out[sent] = time.time(); sent += 1
    if select.select([s], [], [], 0.2)[0]:
        while select.select([s], [], [], 0)[0]:
            m = s.recv(4096); k = struct.unpack(">H", m[:2])[0]; out.pop(k, None)
            if m[3] & 0x0F == 0 and m[-4:] == bytes([192, 0, 2, 6]): got.add(k)
    for k, t in list(out.items()):
        if time.time() - t > 6: del out[k]
print(sent, len(got))
PY

# ── a question into each zone, again and again: the first goes over 53 while 853 is probed, a later one over QUIC ──
# A resolver probes 64 servers at a time, so it takes a few rounds until each of the 400 has been.
most=0; answered=0; rounds=0
for label in a b c d e f g h; do
    python3 "$T/ask.py" 5300 $ZONES 40 $label 60 > "$T/round.out" &
    ASK=$!
    while kill -0 $ASK 2>/dev/null; do
        n=$(stat it upstream_doq_links); [ "${n:-0}" -gt "$most" ] && most=$n
        sleep 0.2
    done
    wait $ASK
    n=$(stat it upstream_doq_links); [ "${n:-0}" -gt "$most" ] && most=$n
    read -r sent got < "$T/round.out"
    rounds=$((rounds + 1)); [ "${got:-0}" -ge $((ZONES - 4)) ] && answered=$((answered + 1))
    # Every server has had its question over QUIC once this many connections were made.
    [ "$(stat it upstream_quic_connects)" -ge $ZONES ] 2>/dev/null && break
    sleep 1
done
doq=$(stat it authority_doq_queries); made=$(stat it upstream_quic_connects)
[ "$answered" = "$rounds" ] && ok "a name in each of $ZONES zones is answered, $rounds times over" || bad "a name in each of $ZONES zones is answered, $rounds times over" "$answered of $rounds rounds whole"
[ "${made:-0}" -ge 300 ] && ok "its servers are asked over QUIC, a connection each ($made made, $doq questions)" \
    || bad "its servers are asked over QUIC, a connection each" "upstream_quic_connects ${made:-<none>}, authority_doq_queries ${doq:-<none>}"
[ "$most" -ge 200 ] && ok "and the connections are kept ($most at most)" || bad "and the connections are kept" "$most at most"
[ "$most" -le 256 ] && ok "no more than the bound of 256" || bad "no more than the bound of 256" "$most QUIC connections at once"
late=$(dig +short +tries=1 +time=5 @127.0.0.1 -p 5300 late.z7.q.lab A 2>/dev/null)
[ "$late" = "192.0.2.6" ] && ok "a name is answered after" || bad "a name is answered after" "${late:-<nothing>}"
[ "$FAIL" -eq 0 ] || echo "  it: $("$BIN" stats it 2>/dev/null | grep -E '^(authority_|upstream_(doq|quic)|referrals_followed)' | tr '\n' ' ')"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 5 ] || exit 1
